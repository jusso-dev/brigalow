# Data persistence, audit chain, and operations

## Database schema and migration isolation

Brigalow persists all tenant metadata, policies, approvals, release windows, credential hashes, encrypted pending OIDC logins, audit entries, signed checkpoints, and optional private CA ledgers in **PostgreSQL 16+**.

- **Strict role separation:**
  - `brigalow_owner` (migrations/bootstrap only): runs `brigalow-admin migrate` and `brigalow-admin org-create` offline from a separate admin host or one-shot Kubernetes Job. Owner credentials **never** enter the runtime container, Key Vault runtime secrets, or Helm runtime Secret.
  - `brigalow_runtime` (member of `brigalow_app`): `NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`. Granted `SELECT`/`INSERT` only on `audit_entries` and `audit_checkpoints`, `SELECT`/`INSERT`/`DELETE` (no `UPDATE`) on pending logins, and read-only `SELECT` on `_sqlx_migrations`.
  - `brigalow_ca` (optional Private CA): separate login inheriting `brigalow_ca` only. The web runtime cannot read or write CA ledger tables, and `brigalow_ca` cannot mutate signing keys or policies.
- **Schema parity verification (`AT-OPS-04`):** On startup, `brigalow-server` validates every applied SQLx migration version and SHA-384 checksum against the embedded migration set and fails closed on missing, extra, failed, or modified migrations.
- **Mandatory transport encryption:** All database connections enforce `sslmode=verify-full` against an operator-supplied CA bundle (`db_ca_file`), including in `lab` mode.

## Tamper-evident audit chain and signed checkpoints

Every security-relevant action appends a row to `audit_entries` inside the same database transaction as the state change, serialised under a per-organisation transaction advisory lock:

- **Encoding v1:** `{seq, org_id, at (Unix ms), actor, action, subject, details, prev_hash}` serialised via **RFC 8785 canonical JSON**, hashed with lowercase hex SHA-256 (`entry_hash`), starting from `seq = 1` and a 64-zero genesis `prev_hash`.
- **Standalone chain checks (`AT-AUD-01`):** `brig audit verify export.jsonl` detects altered entries, reordered entries, and interior deletions. Without an externally retained head or signed checkpoint, standalone verification cannot detect suffix truncation or full chain replacement by a compromised database owner.
- **Dedicated HSM checkpoints & atomic publication (`AT-AUD-02`, `AT-AUD-03`):** On HSM-backed deployments (RHEL 9, VMware Tanzu, Docker Compose, or AKS + Dedicated HSM), `brigalow-audit checkpoint` verifies the complete audit prefix, signs a domain-separated canonical checkpoint record using a **dedicated HSM audit key** (never a signing-policy or CA key), persists it, stages `audit.jsonl`, `checkpoint.json`, `checkpoint.bytes`, `checkpoint.sig`, and `COMPLETE.json` (`0400` + `fsync`) inside a private `0700` sibling directory, and publishes atomically via kernel no-replace rename (`renameat2(RENAME_NOREPLACE)` on Linux, `renameatx_np(RENAME_EXCL)` on macOS).

::: landscape
![Brigalow tamper-evident audit chain, dedicated HSM signed checkpoint publication, atomic no-replace bundle staging, read-only fault recovery (brigalow-audit recover), off-host immutable expected-head verification (brig audit verify --expected-head), and the 5-step disaster-recovery and reconciliation sequence.](../diagrams/drawio/export/08-audit-checkpoints-dr-topology.png)
:::

### Off-host freshness and interrupted checkpoint recovery

1. **Two independent off-host trust inputs:** Store the pinned audit public key (`audit-public.der`) and the latest verified head (`<org>:<seq>:<entry_hash>`) in an immutable archive outside the Brigalow host and database.
2. **Advancing the expected head:** Before updating the external head to a newer checkpoint, verify the new bundle with `brig audit verify --expected-head <new>` AND confirm the new `audit.jsonl` still carries the previous `entry_hash` at the previous `seq`. Any discrepancy indicates history replacement.
3. **Fault recovery (`brigalow-audit recover`):** If `checkpoint` fails after DB persistence, operators run `brigalow-audit recover --org <UUID> --seq <SEQ> --public-key /independent/audit-public.der --output <dir>`. `recover` loads **no key backend** (`backend = "disabled"`), verifies the persisted signature against the pinned public key, and reconstructs a byte-identical bundle with zero additional HSM signing calls.

::: note
**Azure Artifact Signing reference note.** The single-VM Bicep reference (`deploy/azure/main.bicep`) configures no PKCS#11 HSM and therefore has no HSM audit checkpoint key. On that topology, schedule periodic off-host `audit.jsonl` exports into an immutable WORM storage account and record the latest verified head externally; upgrade to Pattern B (AKS + Dedicated HSM) if HSM-signed checkpoints are required.
:::

## Rate limiting, health probes, and readiness

| Operational control | Implementation details |
|---|---|
| **Request body cap** | 64 KiB enforced at both reverse proxy (`client_max_body_size 64k`) and `brigalow-server` |
| **Ingress limits** | Proxy enforces IP rate limit (`10 req/s`, burst `20`), concurrent connection cap (`30`), bounded header/body/read timeouts, `proxy_next_upstream off`, and disabled access/error logs (prevents OIDC code leakage) |
| **Authenticated DB budgets (`AT-OPS-02`)** | `[rate_limit]` (`requests`, `period_seconds`, max 100,000 / 3,600s) enforced on the DB clock under tenant lock. Workload JWTs share a budget by verified actor + scope so token refreshes cannot bypass limits; exhausted budgets return `429` and audit once per window |
| **Liveness (`/livez`)** | Confirms HTTP process responsiveness without restarting the pod during transient database or HSM outages |
| **Readiness (`/healthz`)** | Checks PostgreSQL connectivity, schema parity, and authenticated HSM session (non-blocking lock) or Azure IMDS token availability within bounded timeouts — **never produces a signature** |
| **Native container probe** | `brigalow-server --healthcheck` contacts `http://127.0.0.1:8080/healthz` (HTTP 200 only, no redirects/proxies, 4s timeout), eliminating `curl` from production images |

: Runtime operational controls, rate budgets, and health probes.

## Backup, disaster recovery, and stranded-request inspection

- **What must be backed up:** Encrypted PostgreSQL dumps (all schemas, `_sqlx_migrations`, tenants, policies, windows, approvals, audit chain, checkpoints, CA ledger), non-secret configuration/trust anchors, secret manager vault material, off-host audit checkpoints + CRLs, and HSM keys via the HSM vendor's own backup/HA procedure (Brigalow provides zero key export).
- **Five-step recovery sequence (`AT-OPS-03`):**
  1. Quiesce `brigalow-server` and `brigalow-ca`; safeguard external checkpoints and CRLs; restore PostgreSQL as `brigalow_owner` and verify restricted runtime roles and TLS `verify-full`.
  2. Verify every organisation's audit chain against the external expected head (`brig audit verify --expected-head`). Reconcile snapshot lag against off-host CA revocations, CRL numbers, and consumed release-window caps before enabling service.
  3. Confirm every HSM key UUID resolves to its expected public key with `CKA_SENSITIVE=true` and `CKA_EXTRACTABLE=false`.
  4. Inspect any interrupted `gating` or `signing` requests using `GET /v1/orgs/{org}/requests/{id}/inspection` (`OrgAdmin` / `Auditor`, read-only, always returns `outcome_unknown: true`, `AT-REC-01`). Verify HSM vendor or Azure Artifact Signing logs before deciding whether to submit a new request; never blindly retry or refund window capacity.
  5. Reconcile credentials, policies, windows, and `[login_keys]`, start the single server instance, verify `/healthz`, and run an OpenSSL-verified test signature before opening release traffic.

## Operator-signed release bundles (`AT-REL-03`)

`scripts/operator_release.py` enables operators to cut version 2 release bundles (`brigalow-linux.tar.gz`, `sbom.cdx.json`, canonical `manifest.json`, `manifest.sig`) signed through their own production Brigalow release policy (P-256 or RSA-3072 exponent 65537), published atomically via `renameat2(RENAME_NOREPLACE)` / `renameatx_np(RENAME_EXCL)`, and verified independently with `scripts/verify_release.py --mode operator --public-key <pinned.pem> --expected-key-sha256 <sha256> --expected-revision <commit>` using OpenSSL.
