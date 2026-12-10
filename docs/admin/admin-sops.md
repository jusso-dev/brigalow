# Brigalow administrator SOPs

Standard operating procedures for platform administrators, PKI/HSM key custodians, security approvers, and auditors operating **Brigalow** in production across Microsoft Azure and on-premises (RHEL 9 Podman Quadlet, VMware Tanzu, and hardened Docker Compose).

> **Operational rule:** Never bypass separation of duties, never copy `brigalow_owner` credentials onto the runtime signing host, never print secret values in terminal logs or Run Command outputs, and never blindly retry an interrupted signing request.

## Document control

| Item | Value |
|---|---|
| Document | Brigalow Administrator SOPs |
| Version | 1.0 |
| Date | 10-12-2026 |
| Audience | Platform administrators, Key custodians, Approvers, Auditors, Incident responders |
| Companion docs | Solution Design Document, Deployment Guide, Developer Guide |

## Contents

1. SOP 1: Provision a new organisation and bootstrap database roles
2. SOP 2: Onboard human OIDC authorities and enforce separation of duties
3. SOP 3: Configure CI/CD workload OIDC rules (GitHub Actions and GitLab CI) and scoped API tokens
4. SOP 4: Manage PKCS#11 HSM key lifecycles (generate, CSR, certify, activate, disable, retire)
5. SOP 5: Onboard Azure Artifact Signing, pin root and EKU out of band, and handle incident revocation
6. SOP 6: Configure signing policies, k-of-n approvals, release windows, and pre-sign gates
7. SOP 7: Rotate the encrypted login-state key ring (`[login_keys]`) and respond to compromise
8. SOP 8: Operate signed audit checkpoints, off-host freshness verification, and fault recovery
9. SOP 9: Investigate stranded or interrupted signing requests
10. SOP 10: Operate the optional Private CA (`brigalow-ca`), short-lived leaves, and CRL revocation
11. SOP 11: Execute encrypted backups, disaster-recovery restore drills, and post-restore reconciliation
12. SOP 12: Rotate TLS certificates, runtime DB passwords, and HSM PINs across Azure and on-prem
13. SOP 13: Execute controlled single-instance upgrades and schema cutovers
14. SOP 14: Cut and independently verify operator-signed release bundles

## 1. SOP 1: Provision a new organisation and bootstrap database roles

**When to run:** Initial deployment or onboarding a new isolated tenant (`org_id`).

**Prerequisites:** Offline admin workstation or short-lived admin VM with network access to PostgreSQL (`:5432`) and `brigalow_owner` credentials in `/run/brigalow-admin` (`0700`/`0600`, UID `10001`).

1. Generate a canonical lowercase UUID v4 for the organisation:
   ```bash
   uuidgen | tr '[:upper:]' '[:lower:]'
   ```
2. Verify the owner login holds migration privileges (`SELECT rolcreaterole, rolbypassrls FROM pg_roles WHERE rolname = current_user;`) and run migrations:
   ```bash
   brigalow-admin migrate
   ```
3. On first bootstrap only, create the restricted runtime login via `psql` using `\password` (so plaintext never enters SQL logs or shell history):
   ```sql
   CREATE ROLE brigalow_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
     NOREPLICATION NOBYPASSRLS IN ROLE brigalow_app;
   \password brigalow_runtime
   ```
   Verify `rolsuper = f`, `rolbypassrls = f`, and `pg_has_role('brigalow_runtime', 'brigalow_app', 'member') = t`.
4. Provision the organisation atomically (idempotent for identical UUID + name; fails on conflict):
   ```bash
   brigalow-admin org-create --org <ORG_UUID> --name "<Organisation Name>"
   ```
5. Register the exact `<ORG_UUID>` in `identity.json` under the runtime configuration and perform a controlled restart.

## 2. SOP 2: Onboard human OIDC authorities and enforce separation of duties

**When to run:** Initial tenant setup or IdP group-mapping changes.

1. In your IdP (Microsoft Entra ID, Keycloak, Okta, or AD FS), create an OIDC **public client** enforcing **Authorization Code + S256 PKCE** with exact callback URI `https://<host>/auth/<org_id>/<authority_name>/callback`.
2. Create four distinct IdP security groups with **non-overlapping membership** for `key_custodian`:
   - `brigalow-admins` -> `org_admin`
   - `brigalow-custodians` -> `key_custodian`
   - `brigalow-approvers` -> `approver`
   - `brigalow-auditors` -> `auditor`
3. Require phishing-resistant MFA (Conditional Access / FIDO2) on the Brigalow IdP application for all four groups.
4. Add the authority entry to `identity.json` (`issuer`, `jwks_url`, `human.client_id`, `authorization_url`, `token_url`, `group_roles`), deploy updated config, and restart `brigalow-server`.
5. **Verification:** Sign in as a `key_custodian` test user and confirm signing submission, API token creation, and approval actions are refused (`403`, buttons absent).

## 3. SOP 3: Configure CI/CD workload OIDC rules (GitHub Actions and GitLab CI) and scoped API tokens

**When to run:** Onboarding a build pipeline or issuing an emergency short-lived API token.

1. **GitHub Actions (supports `test` and `release` + DSSE provenance):**
   - Add a workload authority in `identity.json` pinning `issuer = "https://token.actions.githubusercontent.com"` and its HTTPS `jwks_url`.
   - In the workflow, request an OIDC token with exact audience `brigalow:<org_id>` (using `actions/sign/`).
   - Bind the signing policy's submitter rule to exact verified claims: `repository`, `ref` (e.g. `refs/heads/main` or release tag), `workflow`, `environment`, and `ref_protected = true` (mandatory for `release` policies).
2. **GitLab CI (`test` purpose only, no DSSE provenance):**
   - Explicitly configure `provider = "gitlab"` on the authority in `identity.json`. Never reuse the same issuer under two provider profiles in one organisation.
   - Pin exact `project_id`, `project_path`, fully-qualified `ref_path` (`refs/heads/...` or `refs/tags/...`), `ref_protected = "true"`, and allow-listed `pipeline_source` values (never merge-request sources). Ensure GitLab job timeouts stay ≤ 1 hour (Brigalow's 3,600-second maximum JWT lifetime).
3. **Scoped API tokens (systems without OIDC, `test` purpose only):**
   - Issued by an eligible admin (never a `key_custodian`), bound to one project and one policy, with mandatory expiry ≤ 30 days. Deliver once via secret manager; revoke immediately via the API if compromised.

## 4. SOP 4: Manage PKCS#11 HSM key lifecycles (generate, CSR, certify, activate, disable, retire)

**Actor:** Human `KeyCustodian` session only (browser OIDC with CSRF + Origin validation).

1. **Generate in HSM:** Call `POST /v1/orgs/<org>/projects/<project>/keys` with `algorithm` (`rsa3072` or `p256`), `purpose` (`test` or `release`), and `offline` (`true` for high-value release keys requiring release windows). Brigalow creates the key on the configured PKCS#11 token and verifies `CKA_SENSITIVE=true` and `CKA_EXTRACTABLE=false`.
2. **Generate CSR:** Request a PKCS#10 CSR for the key UUID; submit the CSR to your internal PKI, `brigalow-ca`, or an external CA (following CA HSM key-attestation rules where applicable).
3. **Import and validate chain:** Import the issued certificate chain. Brigalow checks leaf SPKI parity, `CA=false`, `digitalSignature`, `id-kp-codeSigning` EKU, validity period, and path validation against configured `[[trust_anchors]]`. Keys whose chain does not lead to a configured anchor remain `untrusted` and cannot bind to `release` policies.
4. **Activate:** Call `POST /v1/orgs/<org>/keys/<key>/activate`.
5. **Disable (incident or pause):** Call `POST /v1/orgs/<org>/keys/<key>/disable`. Database authority revokes before HSM signing is disabled; retry disable if the HSM call fails transiently.
6. **Retire (permanent):** Retire superseded keys; retired keys can never be reactivated. Perform periodic HSM inventory reconciliation for crash orphans (`docs/threat-model.md`).

## 5. SOP 5: Onboard Azure Artifact Signing, pin root and EKU out of band, and handle incident revocation

1. **Out-of-band root & EKU retrieval:** Temporarily assign **Artifact Signing Certificate Profile Signer** on the single certificate profile, run `Get-AzArtifactSigningCertificateRoot` and `Get-AzArtifactSigningCustomerEku` (`Az.ArtifactSigning` PowerShell module), and cross-check:
   - **Public Trust:** compare root DER/SHA-1 against the Microsoft PKI repository table (`microsoft identity verification root certificate authority 2020.crt`) and repeat EKU retrieval on a second independent machine/network.
   - **Private Trust:** repeat both root and EKU retrievals on a second independent machine/network and verify identical SHA-256 hashes (`cmp root.der root-2.der`).
2. **Immediately remove the temporary signer assignment** on both success and every failure path; archive the empty role-assignment check as evidence.
3. **Register & activate:** Redeploy `main.bicep` with `artifactSigningRootDerBase64` and `artifactSigningBindings`, restart `brigalow.service`, then register and activate the remote key UUID as `KeyCustodian`.
4. **Incident revocation:** Disabling the key in Brigalow stops Brigalow from invoking Azure, **but does not revoke the Managed Identity's Azure RBAC assignment**. For any key or host incident, immediately (a) disable the key in Brigalow, (b) remove the **Artifact Signing Certificate Profile Signer** role assignment from `<prefix>-id` in Azure, and (c) revoke or disable the certificate profile in Azure Portal if compromise is suspected.

## 6. SOP 6: Configure signing policies, k-of-n approvals, release windows, and pre-sign gates

1. **Signing policy:** As `OrgAdmin` or `ProjectAdmin`, bind an active key matching the exact policy `purpose` (`test` or `release`), restrict `algorithms` (`rsa3072` only for `artifact_signing`), set timestamp mode (`required`, `optional`, or `disabled`), and configure verified OIDC submitter rules.
2. **k-of-n approvals:** Configure quorum *k* and explicit eligible `Approver` IDs (default 24h expiry). Confirm at least *k* eligible approvers exist excluding submitters and custodians. Remember: a single `deny` rejects the request immediately, and there is no bulk-approve button.
3. **Release windows (`offline` keys):** Open a named, time-boxed window (`start_at` to `end_at`) with an explicit integer signature cap (e.g. `cap = 5`). Capacity decrements atomically before each signing attempt and is never refunded on backend failure.
4. **Pre-sign webhook gates:** Provision a per-gate `0600` HMAC secret file on the signing host, configure the HTTPS gate URL and timeout in `config.toml`, and verify fail-closed behaviour (timeout or bad HMAC transitions request to `gate_failed` with zero backend calls).

## 7. SOP 7: Rotate the encrypted login-state key ring (`[login_keys]`) and respond to compromise

**Routine rotation (recommended every 90 days or well before 2^31 logins):**

1. Generate a new 32-byte base64 key with a brand-new unique ID (never reuse an existing ID):
   ```bash
   umask 077
   openssl rand -base64 32 | tr -d '\n' > login-key-2027-03
   ```
2. Update `[login_keys]` so the new key is `active` and the old key moves to `previous` (at most 4 previous keys):
   ```toml
   [login_keys]
   active = { id = "2027-03", file = "/run/brigalow/login-key-2027-03" }
   previous = [{ id = "2026-12", file = "/run/brigalow/login-key-2026-12" }]
   ```
3. Perform a controlled server restart (on Azure: update operator vault + redeploy + restart `brigalow.service`; on RHEL/Tanzu: update secret store + restart).
4. After at least 10 minutes (exceeding the 5-minute pending-login TTL plus restart margin), remove the old entry from `previous`, delete the old key file, and restart cleanly.

**Suspected compromise:** Remove the compromised key immediately without placing it in `previous` and restart. Only in-flight logins (< 5 minutes old) are invalidated; revoke active browser sessions separately if session cookies may also be exposed.

## 8. SOP 8: Operate signed audit checkpoints, off-host freshness verification, and fault recovery

Applies to HSM-backed deployments (RHEL 9, VMware Tanzu, Docker Compose, AKS + Dedicated HSM).

1. **One-time audit key initialisation** (using a dedicated HSM audit partition, never a signing-policy key):
   ```bash
   brigalow-audit init --output /secure/audit-key
   ```
   Distribute `audit-key/audit-public.der` to your independent off-host verification archive through an out-of-band trusted channel.
2. **Scheduled checkpoint publication:**
   ```bash
   brigalow-audit checkpoint --org <ORG_UUID> \
     --key /secure/audit-key/audit-key.json \
     --output /var/lib/brigalow-checkpoints/cp-$(date -u +%Y%m%dT%H%M%SZ)
   ```
3. **Verify before advancing the external expected head:**
   - Run `brig audit verify <bundle>/audit.jsonl --checkpoint <bundle>/checkpoint.json --public-key /independent/audit-public.der --expected-head <new_org>:<new_seq>:<new_hash>`.
   - Confirm that the line at `<old_seq>` inside `<bundle>/audit.jsonl` still carries `<old_entry_hash>`.
   - Copy the complete bundle (containing `COMPLETE.json`) to off-host WORM storage and advance the external expected-head record. If either check fails, halt and treat the database audit history as potentially tampered.
4. **Recover an interrupted checkpoint (zero additional HSM calls):**
   ```bash
   brigalow-audit recover --org <ORG_UUID> --seq <SEQ> \
     --public-key /independent/audit-public.der \
     --output /var/lib/brigalow-checkpoints/cp-recovered-<SEQ>
   ```
   `recover` runs with `backend = "disabled"` (no HSM needed) and verifies the persisted record against the pinned public key. Delete any abandoned `.brigalow-stage-*` directories after recovery.

## 9. SOP 9: Investigate stranded or interrupted signing requests

**When to run:** After a server crash, HSM hang, or network timeout leaves a request in `gating` or `signing`.

1. **Never automatically resubmit** — a new submission creates a new request ID and may produce a duplicate signature or consume another release-window slot.
2. As human `OrgAdmin` or `Auditor`, query the read-only inspection endpoint:
   ```bash
   GET /v1/orgs/<org_id>/requests/<request_id>/inspection
   ```
   The response returns `outcome_unknown: true`, whether backend invocation was possible, and up to 64 audit sequence/action summaries without mutating state or touching the HSM.
3. Quiesce submission if needed, then inspect your **HSM audit logs** (or **Azure Artifact Signing account activity logs** using the recorded `operation_id`) to determine whether a signature was actually generated.
4. Record the forensic determination in your incident/change ticket before authorising any replacement signing request.

## 10. SOP 10: Operate the optional Private CA (`brigalow-ca`), short-lived leaves, and CRL revocation

1. Run `brigalow-ca` exclusively on a separate offline/operator host using the dedicated `brigalow_ca` database login and dedicated HSM intermediate partition (root CA stays offline).
2. Configure immutable signing profiles under an **operator-owned IANA PEN OID arc**. Issued leaves carry `CA=false`, `digitalSignature`, `id-kp-codeSigning`, and exact 72-hour validity, reserved per UTC day under DB lock.
3. Publish signed 24-hour CRLs on schedule and distribute the public CRL file to relying parties (MDM/WDAC/admission controllers).
4. On key compromise or interrupted issuance intent, revoke the serial/day in `brigalow-ca`, publish an updated CRL immediately, and verify with `openssl verify -crl_check`.

## 11. SOP 11: Execute encrypted backups, disaster-recovery restore drills, and post-restore reconciliation

1. **Scheduled backups:** Take encrypted `pg_dump` / WAL archives of PostgreSQL (including `_sqlx_migrations`, audit chain, checkpoints, and CA ledger), back up non-secret configs/trust anchors separately, maintain HSM vendor HA/backup copies, and archive signed audit checkpoints + CRLs off-host.
2. **Five-step recovery drill (quarterly):**
   - **Step 1:** Stop `brigalow-server` and `brigalow-ca`; restore PostgreSQL into an isolated target as `brigalow_owner`; verify restricted `brigalow_runtime`/`brigalow_ca` grants and TLS `verify-full`.
   - **Step 2:** Export every organisation's audit chain and run `brig audit verify --expected-head` against the external head. Reconcile any snapshot lag against off-host CRL numbers, revocations, and consumed release-window caps.
   - **Step 3:** Confirm every HSM key UUID resolves to its expected public key (`CKA_SENSITIVE=true`, `CKA_EXTRACTABLE=false`).
   - **Step 4:** Confirm pending approvals survived intact and inspect any stranded `gating`/`signing` intents (SOP 9).
   - **Step 5:** Start the single instance, verify `/healthz` HTTP 200, and sign a test digest verified independently with OpenSSL before resuming production releases.

## 12. SOP 12: Rotate TLS certificates, runtime DB passwords, and HSM PINs across Azure and on-prem

| Secret / credential | Azure VM (`deploy/azure`) | RHEL 9 Podman Quadlet | VMware Tanzu (TKG) / AKS |
|---|---|---|---|
| **TLS `tls.crt` / `tls.key`** | Upload new PEMs to `<operator-vault>`, redeploy `main.bicep`, `systemctl restart brigalow.service` | Update secret manager -> refresh `/run/brigalow/tls` (`0600`, UID `101`), run `brigalow-preflight.py`, `systemctl restart brigalow-proxy` | Update `brigalow-ingress-tls` Secret (Contour/Ingress hot-reloads) |
| **`brigalow_runtime` DB password** | Rotate in Postgres (`\password`), upload to `<operator-vault>`, redeploy `main.bicep`, restart `brigalow.service` | Rotate in Postgres, update `/run/brigalow/config/db-password` (`0600`, UID `10001`), restart `brigalow-server` | Rotate in Postgres, update `brigalow-runtime-secret`, `kubectl rollout restart deployment/brigalow` |
| **HSM partition PIN** | N/A (`artifact_signing` uses IMDS MI; no PIN) | Rotate via HSM vendor admin tool, update `/run/brigalow/config/hsm-pin` (`0600`, UID `10001`), restart `brigalow-server` | Rotate via HSM tool, update `brigalow-runtime-secret`, `kubectl rollout restart deployment/brigalow` |

## 13. SOP 13: Execute controlled single-instance upgrades and schema cutovers

1. Review release notes and verify the target container image digest (`@sha256:`) and SBOM.
2. Execute pre-upgrade PostgreSQL backup and signed audit checkpoint (SOP 8 & 11).
3. Quiesce the single server instance (`systemctl stop brigalow-server` or `kubectl scale deployment/brigalow --replicas=0`).
4. Run `brigalow-admin migrate` using `brigalow_owner` from the offline admin host or one-shot `migrate-job.yaml`.
5. Update the pinned `@sha256:` image digest, start the single instance, and verify `/healthz` + test-purpose signature.

## 14. SOP 14: Cut and independently verify operator-signed release bundles

1. Provision a release-purpose P-256 or RSA-3072 (exponent 65537) HSM key, publish its exported public PEM and SPKI SHA-256 fingerprint through an independent trusted channel, and record the exact target git commit.
2. From a clean checkout at `<full-commit>` with a valid workload OIDC token in `BRIGALOW_TOKEN`:
   ```bash
   python3 scripts/operator_release.py \
     --binaries target/release \
     --output dist/brigalow-<commit> \
     --public-key /independent/release-public.pem \
     --expected-key-sha256 <reviewed-sha256> \
     --expected-revision <full-commit> \
     --server https://<host> --org <ORG_UUID> --project <PROJECT_UUID> \
     --policy release --ca-file /path/to/server-ca.pem
   ```
3. Consumers verify independently (never trusting a key shipped inside the bundle):
   ```bash
   python3 scripts/verify_release.py dist/brigalow-<commit> \
     --mode operator \
     --public-key /independent/release-public.pem \
     --expected-key-sha256 <reviewed-sha256> \
     --expected-revision <full-commit>
   ```
