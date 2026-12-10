# Verification, RAID log, and appendices

## Acceptance test traceability matrix

Brigalow maintains **41 implemented automated acceptance test IDs** (plus 1 planned HA concurrency test, `AT-HA-02`, intentionally blocking multi-replica scaling). Independent external tools (OpenSSL 3, `osslsigncode`, `cosign`, `gpg`, `helm`, `az bicep`) verify cryptographic outputs and manifests so the codebase never tests solely against itself.

| Category | Test IDs | Automated verification location | Qualification scope |
|---|---|---|---|
| **Operations & Reference** | `AT-OPS-01` .. `AT-OPS-05` | `crates/brigalow-server/tests/redaction.rs`, `scripts/backup_restore.py`, `crates/brigalow-store/tests/admin.rs`, `scripts/production_test.py`, `scripts/test_helm.py`, `deploy/on-prem/test_on_prem.py` | Secret redaction, DB rate budgets, scratch restore drill, owner/runtime split, production container + proxy + Helm + RHEL/Tanzu/AKS offline guards |
| **Audit Integrity** | `AT-AUD-01` .. `AT-AUD-03` | `crates/brig/tests/audit.rs`, `crates/brig/tests/checkpoints.rs`, `crates/brigalow-server/tests/checkpoints.rs`, `src/publish.rs` | 1,000-entry chain tamper detection, HSM-signed checkpoints + OpenSSL verify, fault injection + read-only `recover` + `--expected-head` rollback rejection |
| **Tenancy** | `AT-TEN-01` | `crates/brigalow-store/tests/foundations.rs`, `crates/brigalow-server/tests/identity.rs` | Store RLS + composite FKs; route-registry-generated cross-tenant `404` checks on every HTTP endpoint |
| **Identity & Shared Login** | `AT-ID-01` .. `AT-ID-04`, `AT-HA-01` | `crates/brigalow-server/tests/identity.rs`, `auth::oidc`, `auth::gitlab`, `auth::login_keys` | Human PKCE S256, GitHub & GitLab (test-only) workload JWTs, replay `409`, AES-256-GCM cross-instance login state & key rotation |
| **Multi-Process HA** | `AT-HA-02` *(not implemented)* | Blocked on `plans/006-fencing-and-resolution.md` | Multi-replica signing/HSM concurrency remains unsupported; Helm & Bicep enforce 1 replica |
| **Keys & Certificates** | `AT-KEY-01` .. `AT-KEY-03`, `AT-CERT-01` .. `AT-CERT-02` | `crates/brigalow-crypto/tests/custody.rs`, SoftHSM Linux suite, `config::tests` | Prod software refusal, RSA-3072/P-256 policy, `CKA_EXTRACTABLE=false`/`CKA_SENSITIVE=true`, CSR/chain validation, trust-tier labels |
| **Policy & Signing** | `AT-POL-01` .. `AT-POL-03`, `AT-SIGN-01` .. `AT-SIGN-03` | `crates/brigalow-server/tests/identity.rs`, `crates/brigalow-crypto/tests/timestamps.rs` | Purpose binding, OIDC claim rules, digest-only `brig sign`, OpenSSL raw/CMS verification, verified HTTPS RFC 3161 TSA |
| **Approvals & Windows** | `AT-APR-01` .. `AT-APR-03`, `AT-REL-01` .. `AT-REL-03` | `crates/brigalow-core`, `crates/brigalow-server`, `scripts/test_release.py` | 2-of-3 quorum & deny-wins, requester/custodian exclusion, DB expiry, 20-request cap-5 race, operator v2 release bundles |
| **Recovery, Gates & DSSE** | `AT-REC-01`, `AT-GATE-01` .. `AT-GATE-02`, `AT-ATT-01` | `crates/brigalow-server/tests/identity.rs` | Read-only stranded inspection, fail-closed HMAC gates, deterministic rebuild gate, OpenSSL-verified claim-bound DSSE |
| **Tools, CA & Cloud Mocks** | `AT-INT-01`, `AT-CA-01` .. `AT-CA-02`, `AT-AZ-01`, `AT-PUB-01`, `AT-WEB-01` | Linux tools container, `private_ca.rs`, `support/artifact_signing.rs`, `deploy/azure/test_azure.py`, `support/csc.rs` | `osslsigncode`/`jsign`/`cosign`/`gpg` via PKCS#11, 72h Private CA + CRLs, Azure Artifact Signing mock + offline Bicep, CSC v2 mock, CSRF/CSP/escaping |

: Complete acceptance test traceability matrix across Phases 0–9.

## RAID log (Risks, Assumptions, Issues, Dependencies)

| Ref | Type | Description | Mitigation / status |
|---|---|---|---|
| **R-01** | Risk | Single server replica creates a planned-maintenance window during upgrades or host reboots | Pending browser logins and active sessions survive restarts via Postgres (`AT-HA-01`); `Recreate` rollout bounds downtime; HA concurrency tracked in `AT-HA-02` |
| **R-02** | Risk | Vendor HSM client library hangs indefinitely inside native PKCS#11 C call | Configure vendor transport timeouts (e.g. NTLS timeout); `/healthz` uses non-blocking session lock so probes fail boundedly without queuing |
| **R-03** | Risk | Azure Artifact Signing Bicep template has not yet been exercised against a live Azure subscription | Follow `docs/runbooks/azure-first-deployment.md` top to bottom on a non-production trial subscription first; record any Microsoft Learn drift |
| **R-04** | Risk | Azure Artifact Signing certificates expire after 72 hours and Microsoft's TSA is HTTP-only (refused by Brigalow) | Configure an operator-trusted HTTPS RFC 3161 TSA (`tsaUrl`, `tsaSignerDerBase64`, `tsaAnchorDerBase64`) or apply timestamps downstream |
| **R-05** | Risk | Azure Artifact Signing is not available in Australian Azure regions (as of 13-11-2026) | For strict Australian data residency, deploy Pattern B (Private AKS in Australia East + Dedicated HSM / ExpressRoute HSM) or on-premises RHEL 9 / VMware Tanzu |
| **A-01** | Assumption | Operators build, scan, and digest-pin their own production HSM image incorporating licensed vendor PKCS#11 libraries | Provided `Dockerfile` (`production`) and `deploy/on-prem/rhel-podman/Containerfile.ubi9` enforce UID `10001`, no SoftHSM, and no compilers |
| **A-02** | Assumption | Kubernetes CNI (Antrea on Tanzu, Cilium/NPM on AKS) actively enforces `networking.k8s.io/v1` `NetworkPolicy` | Operators must run positive and negative CNI enforcement tests during cluster qualification |
| **I-01** | Issue | Stranded `signing` / `gating` requests after a process crash currently support read-only inspection only (`AT-REC-01`) | Terminal operator resolution is intentionally gated on fencing/quiescence design (`plans/006-fencing-and-resolution.md`) |
| **I-02** | Issue | GitLab CI workload OIDC is restricted to `test` purpose without DSSE provenance (`AT-ID-04`) | Awaits versioned contract for GitLab protected refs, environments, and pipeline provenance against real GitLab instances |
| **D-01** | Dependency | Azure Artifact Signing requires portal-only Identity Validation (`identityValidationId`) and `Microsoft.CodeSigning` provider registration | Documented as Phase 1 prerequisite in the Deployment Guide and `azure-first-deployment.md` |
| **D-02** | Dependency | PostgreSQL Flexible Server on Azure requires `BYPASSRLS` + `CREATEROLE` for `brigalow-admin migrate` | Verified explicitly in Phase 5 bootstrap (`SELECT rolcreaterole, rolbypassrls FROM pg_roles`) before running migrations |

: Brigalow solution RAID log.

## Appendix A: Core configuration reference (`config.toml` and `identity.json`)

```toml
# Production runtime config.toml (0600, owned by UID 10001, mounted at /run/brigalow/config.toml)
# Never put passwords, PINs, or login keys inline; reference 0600 files only.
mode = "production"
bind = "0.0.0.0:8080"

# Backend: "pkcs11" (on-prem / AKS HSM) OR "artifact_signing" (Azure VM)
backend = "pkcs11"
backend_id = "corp-luna-hsm-01"
hsm_module = "/usr/safenet/lunaclient/lib/libCryptoki2_64.so"
hsm_token = "brigalow-signing"
hsm_pin_file = "/run/brigalow/hsm-pin"

db_host = "pg-signing.corp.internal"
db_port = 5432
db_name = "brigalow"
db_user = "brigalow_runtime"
db_ca_file = "/run/brigalow/db-ca.pem"
db_password_file = "/run/brigalow/db-password"

[login_keys]
active = { id = "2026-12", file = "/run/brigalow/login-key" }
previous = []

[rate_limit]
requests = 600
period_seconds = 60

[[trust_anchors]]
name = "corp-signing-root"
tier = "private" # "private" or "external-ca"
file = "/run/brigalow/corp-root.der"

[tsa]
url = "https://tsa.corp.internal/tsr"
signer_file = "/run/brigalow/tsa-signer.der"
anchors = ["/run/brigalow/tsa-anchor.der"]
```

```json
{
  "public_url": "https://signing.corp.internal",
  "authorities": [
    {
      "org_id": "00000000-0000-4000-8000-000000000000",
      "name": "staff",
      "issuer": "https://login.microsoftonline.com/<tenant-id>/v2.0",
      "jwks_url": "https://login.microsoftonline.com/<tenant-id>/discovery/v2.0/keys",
      "human": {
        "client_id": "<app-registration-client-id>",
        "authorization_url": "https://login.microsoftonline.com/<tenant-id>/oauth2/v2.0/authorize",
        "token_url": "https://login.microsoftonline.com/<tenant-id>/oauth2/v2.0/token",
        "group_roles": {
          "<admins-group-id>": "org_admin",
          "<custodians-group-id>": "key_custodian",
          "<approvers-group-id>": "approver",
          "<auditors-group-id>": "auditor"
        }
      },
      "workloads": []
    }
  ]
}
```
