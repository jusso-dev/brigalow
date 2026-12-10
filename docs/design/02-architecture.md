# Logical architecture

## System overview

Brigalow separates its HTTP control plane, domain logic, cryptographic adapters, persistence layer, and offline operator tooling into distinct Cargo crates and runtime boundaries. All human UI views are server-rendered with Askama and vendored htmx — there is no Node.js runtime or JavaScript build pipeline, and every HTTP response carries a strict Content Security Policy prohibiting inline scripts and styles.

::: landscape
![Brigalow logical solution architecture showing human and CI callers, the single-instance Axum control plane, separated operator CLIs, PostgreSQL with forced RLS, the two separate trust tiers (Self-Hosted PKCS#11 HSM vs External/Public Azure Artifact Signing and CAs), and external RFC 3161 TSA and pre-sign gates.](../diagrams/drawio/export/01-logical-architecture.png)
:::

## Cargo workspace and dependency boundaries

Enforcing strict crate boundaries prevents I/O, network calls, or database state from leaking into policy and RBAC evaluation:

| Crate / binary | Responsibility | Hard architectural boundary |
|---|---|---|
| `brigalow-core` | Domain types, policy evaluation, RBAC invariants, approval state machine, RFC 8785 canonical audit chain | **Strictly zero I/O** (no network, filesystem, clock, or database dependencies). Exhaustively unit-tested. |
| `brigalow-crypto` | `KeyBackend` trait, PKCS#11 (`cryptoki`), lab software backend, Azure Artifact Signing `rotating::verify`, CSR/X.509 validation (`rustls-webpki`), CMS (`cms`), RFC 3161 TSA client | Vetted RustCrypto / `x509-cert` / `aws-lc-rs` / HSM mechanisms only. Never hand-rolls cryptographic primitives. |
| `brigalow-store` | PostgreSQL persistence via `brigalow-postgres` (thin re-export over official `sqlx-core`/`sqlx-postgres`, excluding SQLite), embedded SQLx migrations, tenant-scoped handles | Every tenant table carries `org_id` with forced RLS and composite foreign keys. Runtime role has read-only access to `_sqlx_migrations`. |
| `brigalow-server` | `brigalow-server` (Axum API + Askama UI + `--healthcheck`), `brigalow-admin` (owner migrate/bootstrap), `brigalow-audit` (HSM checkpoint/recover), `brigalow-ca` (optional private CA) | Single HTTP process behind a TLS proxy. Production mode refuses disabled/lab backends, missing identity, or schema drift. |
| `brig` | End-user and CI CLI (`brig sign`, `brig audit verify`) | Streams artefacts through local SHA-256; never uploads whole files; reads tokens from environment only; refuses redirects. |
| `brigalow-pkcs11` | Client C ABI (`libbrigalow_pkcs11.so`) exposing one policy-bound RSA signing reference to native tools (`osslsigncode`, `jsign`, `cosign`, GPG, OpenSSL) | No private key material, generation, wrapping, or decryption exposed; bounded 64-session and 16 MiB chunk limits; strict SHA-256 `DigestInfo` validation. |

: Cargo workspace crate responsibilities and enforced boundaries.

## Signing request lifecycle and fail-closed state machine

Every signing request progresses through a deterministic, database-persisted state machine. No state transition occurs without a matching append to `audit_entries` inside the same PostgreSQL transaction, serialised by a per-organisation transaction advisory lock.

::: landscape
![End-to-end Brigalow signing request lifecycle, showing the six progression stages from digest-only submission through OIDC policy authorisation, k-of-n approvals, fail-closed pre-sign gates, backend signing (PKCS#11 HSM vs Azure Artifact Signing), and output/TSA delivery alongside fail-closed terminal states and same-transaction audit recording.](../diagrams/drawio/export/06-signing-request-lifecycle.png)
:::

### Stage-by-stage invariants

1. **Submit (`submitted`):** The client hashes the artefact locally and submits `{project, policy, digest_alg, digest, artifact_name, metadata}` with a single-use `request_id` (replay returns `409 Conflict`). Maximum body size is 64 KiB enforced at both the reverse proxy and Axum.
2. **Authorise (`authorised`):** The server verifies the caller's credential (OIDC JWT signature against pinned issuer JWKS, exact `aud = brigalow:<org>`, `exp`/`nbf`, lifetime ≤ 3,600 s; or hashed scoped API token). Submitter rules evaluate verified claims only — never self-reported request metadata. Policy purpose (`test` vs `release`) must match the bound key's purpose at both policy creation and sign time.
3. **Approve (`awaiting_approval`):** If the policy requires approvals (k-of-n), eligible human `Approver` principals review the exact digest, verified claims, key trust tier, and gate results in the Askama UI or API. Requesters and `KeyCustodian` principals are excluded in `brigalow-core`. Any single `deny` rejects immediately; approval deadlines use the database clock (default 24 hours).
4. **Gate (`gating`):** A durable `gating` intent commits before outbound calls. Each configured gate receives an HTTPS POST signed with a per-gate HMAC-SHA256 secret (0600 file), carrying a random per-invocation nonce, request ID, digest, and verified claims (no credentials or arbitrary metadata). Responses must verify with a separate domain-separated HMAC before the bounded timeout; any timeout, HTTP error, redirect, or invalid signature fails closed (`gate_failed`).
5. **Sign (`signing`):** Policy, key status, certificate chain validity, and (for `offline` keys) release-window time bounds and signature cap are revalidated transactionally. The window cap decrements atomically and a durable `signing` intent commits **before** calling the key backend. Crashes leave a stranded `signing` row that is **never automatically retried**; operators inspect it read-only (`GET /v1/orgs/{org}/requests/{id}/inspection`) and reconcile against HSM or Azure logs.
6. **Output & timestamp (`signed`):** For PKCS#11, Brigalow formats the raw signature or detached CMS/PKCS#7 and optionally obtains an RFC 3161 timestamp from a configured HTTPS TSA (checking nonce, signature imprint, generation time, critical exclusive `timeStamping` EKU, and CA path). For `artifact_signing`, every returned bundle and signature passes `rotating::verify` before any output is persisted or returned. Optional DSSE provenance binds the digest and verified CI claims using a second signature under the same request.

## Single-instance topology boundary

Brigalow persists pending browser OIDC logins in PostgreSQL (encrypted with AES-256-GCM under `[login_keys]`, ADR 0004), so a controlled single-instance restart no longer breaks in-flight logins or existing sessions. However, **only one server replica is supported today**:

- Multi-process signing, gate, release-window cap, and expiry races (`AT-HA-02`) and distributed fencing/quiescence (`plans/006-fencing-and-resolution.md`) are not yet implemented.
- The Helm chart (`deploy/helm/brigalow`) rejects `replicas != 1` at template time and uses `strategy.type: Recreate` with `terminationGracePeriodSeconds: 40` to prevent overlapping pods during upgrades.
- The Azure Bicep reference (`deploy/azure/main.bicep`) provisions a single Trusted Launch VM with no scale set.
