# Introduction

## Purpose and audience

This Solution Design Document (SDD) defines the technical, security, and hosting architecture for **Brigalow**, an open-source, self-hosted code and artefact signing control plane written in Rust. It is the formal design record for security architects, platform owners, PKI/HSM custodians, Azure landing-zone engineers, and on-premises infrastructure teams (Red Hat Enterprise Linux and VMware Tanzu) evaluating or preparing to operate Brigalow.

Read this document alongside its three operational companion books in `docs/`:

- **Brigalow Deployment Guide** (`docs/Brigalow-Deployment-Guide.pdf` / `.docx`) — step-by-step build, deployment, bootstrap, upgrade, and troubleshooting procedures for Microsoft Azure (Bicep VM and AKS), RHEL 9 Podman Quadlet, VMware Tanzu (TKG/TKGs), and hardened Docker Compose.
- **Brigalow Administrator SOPs** (`docs/Brigalow-Admin-SOPs.pdf` / `.docx`) — fourteen numbered standard operating procedures covering onboarding, key custody, Azure root/EKU pinning, login-key rotation, audit checkpoints, stranded-request investigation, private CA operation, and disaster-recovery drills.
- **Brigalow Developer Guide** (`docs/Brigalow-Developer-Guide.pdf` / `.docx`) — Cargo workspace layout, I/O-free domain invariants, local acceptance harness, parser fuzzing, and branded documentation rebuilds.

## Problem statement

Software signing keys frequently leak onto build agents, CI runners, developer laptops, or unmonitored cloud vaults because commercial signing platforms carry high licensing costs and SaaS dependencies, while legacy open-source signing servers have dropped hardware security module (HSM) support in community editions. Brigalow solves this by separating **build execution** from **signing custody and policy authority**:

1. Build hosts hash artefacts locally (`brig` CLI or `brigalow-pkcs11`) and transmit only a **32-byte SHA-256 digest** over verified HTTPS.
2. `brigalow-server` authenticates the caller (human OIDC + PKCE, CI workload OIDC JWT, or short-lived scoped API token), enforces tenant-isolated signing policy, collects asynchronous k-of-n approvals, executes fail-closed pre-sign webhook gates, and enforces atomic release-window signature caps.
3. The bound signing backend (operator-owned **PKCS#11 HSM** or **Azure Artifact Signing**) produces the cryptographic signature without Brigalow ever holding or exporting private key material.
4. Every state transition commits atomically inside PostgreSQL alongside an RFC 8785 canonical JSON, SHA-256 hash-chained audit entry verifiable offline.

## Two trust tiers (binding product boundary)

The separation between **self-hosted trust** and **public trust** is binding across every UI screen, API response, configuration check, and document. Brigalow never asserts public trust on its own.

| Dimension | Self-hosted trust (Brigalow delivers alone) | Public trust (requires an external CA) |
|---|---|---|
| **Relying parties** | Systems you configure: MDM, Windows App Control (WDAC), container admission controllers (Kyverno/OPA), firmware roots, internal package repos | Operating systems and browsers out of the box (Windows SmartScreen, macOS Gatekeeper, Authenticode defaults) |
| **Certificate issuer** | Brigalow's optional operator-only Private CA (`brigalow-ca`), or your existing enterprise internal PKI | Publicly trusted CA after identity validation (e.g. DigiCert, Sectigo, SSL.com, Microsoft Azure Artifact Signing) |
| **Key custody** | Operator PKCS#11 HSM recommended; software keys permitted strictly in `lab` mode (refused in `production`) | Certified hardware governed by CA rules: operator HSM with CA key attestation, or CA-hosted remote signing (Azure Artifact Signing / CSC) |
| **Trust label in Brigalow** | `private` (when validated against an operator-pinned private anchor) or `untrusted` (cannot bind to `release` policies) | `external-ca` (records operator anchor classification only — never an automated claim of OS/browser acceptance) |
| **What Brigalow adds** | Complete control plane: key custody, policy, approvals, release windows, gates, short-lived certs, audit | Policy, verified CI claims, approvals, release windows, gates, and tamper-evident audit in front of the CA-governed key |

: Comparison of Brigalow's two trust tiers and operational boundaries.

::: warning
**No public-trust or certification claims.** Brigalow itself is not FIPS 140 validated, Common Criteria certified, or a public CA. Operators may run Brigalow against a validated HSM or a public CA service; compliance and platform acceptance remain governed by the operator's hardware, CA contract, and independent assessment.
:::

## Scope and deliberate non-features

### Implemented capabilities (Phases 0–9)

| Capability area | Summary of implemented behaviour | Primary verification |
|---|---|---|
| **Tenancy & RBAC** | Multi-organisation isolation via `org_id`, PostgreSQL forced RLS, cross-tenant `404` responses, 6 roles (`OrgAdmin`, `KeyCustodian`, `ProjectAdmin`, `Approver`, `Submitter`, `Auditor`) | `AT-TEN-01`, `AT-ID-01..04` |
| **Identity** | Human OIDC Auth Code + S256 PKCE with AES-256-GCM encrypted shared login state; GitHub Actions (release/test) and GitLab CI (test-only) workload OIDC; 256-bit hashed API tokens (≤ 30 days) | `AT-ID-01..04`, `AT-HA-01`, `AT-WEB-01` |
| **Key custody** | Unified `KeyBackend` trait: PKCS#11 (`cryptoki`, RSA-3072 / P-256, non-extractable), `artifact_signing` (Azure rotating 72h RSA-3072 with per-op verification), lab software (refused in prod), lab CSC v2 mock | `AT-KEY-01..03`, `AT-CERT-01..02`, `AT-AZ-01`, `AT-PUB-01` |
| **Policy & signing** | Immutable signing policies with `test` vs `release` purpose separation, verified OIDC claim rules, digest-only API, `brig` CLI, raw / detached CMS / verified HTTPS RFC 3161 timestamps | `AT-POL-01..03`, `AT-SIGN-01..03` |
| **Approvals & windows** | Async k-of-n approvals (deny wins, requester/custodian excluded, no bulk approve, DB-clock expiry), named release windows with atomic signature caps, signed HMAC notifications | `AT-APR-01..03`, `AT-REL-01..02` |
| **Gates & provenance** | Fail-closed bidirectional HMAC-SHA256 pre-sign webhook gates; claim-bound in-toto/SLSA DSSE provenance envelopes | `AT-GATE-01..02`, `AT-ATT-01` |
| **Native tools & CI** | `brigalow-pkcs11` C ABI client for `osslsigncode`, `jsign`, `cosign`, GPG, and OpenSSL; GitHub Action OIDC wrapper | `AT-INT-01` |
| **Private CA & operations** | Out-of-band `brigalow-ca` (72h leaves, operator PEN OID, 24h CRLs); DB-shared rate budgets; dedicated HSM audit checkpoints with atomic `RENAME_NOREPLACE` publication & read-only recovery; backup/restore drill; operator v2 release bundles | `AT-CA-01..02`, `AT-OPS-01..05`, `AT-AUD-01..03`, `AT-REC-01`, `AT-REL-03` |

: Summary of implemented Brigalow v1 capabilities across Phases 0–9.

### Deliberate non-features

Brigalow intentionally omits the following features as permanent security invariants:

- **No private key export endpoint**, even for `OrgAdmin` or `KeyCustodian`.
- **No bulk "approve all" action** in the API or Web UI; every approval is an explicit individual decision.
- **No silent HSM-to-software fallback**; `mode = "production"` fails closed at startup if the configured backend is unavailable or set to `software`.
- **No whole-artifact upload by default**; request bodies are capped at 64 KiB and accept SHA-256 digests only.
- **No multi-replica horizontal scaling yet**; `replicas = 1` with `Recreate` rollout is enforced in Helm and Bicep until multi-process signing fencing (`AT-HA-02`) is implemented and qualified.

## Conventions and acronyms

| Term | Meaning in this document |
|---|---|
| **CMS / PKCS#7** | Cryptographic Message Syntax detached signature container (`RFC 5652`) |
| **CSC** | Cloud Signature Consortium remote-signing API v2 (implemented as a loopback lab mock) |
| **DSSE** | Dead Simple Signing Envelope used for claim-bound in-toto/SLSA provenance |
| **EKU** | X.509 Extended Key Usage (`id-kp-codeSigning`, `1.3.6.1.5.5.7.3.3`, plus Azure profile OID `1.3.6.1.4.1.311.97.*`) |
| **HSM** | Hardware Security Module accessed via OASIS PKCS#11 v2.40/3.0 (`cryptoki`) |
| **IMDS** | Azure Instance Metadata Service (`http://169.254.169.254/metadata/identity/oauth2/token`) |
| **PEN** | IANA Private Enterprise Number used for operator-owned Private CA profile OID arcs |
| **Quadlet** | Podman 4.4+ systemd generator translating `.container` and `.network` units into native systemd services on RHEL 9 |
| **RLS** | PostgreSQL Row-Level Security (`ENABLE` and `FORCE ROW LEVEL SECURITY`) |
| **TKG / TKGs** | VMware Tanzu Kubernetes Grid / vSphere with Tanzu Supervisor workload clusters |
| **TSA** | RFC 3161 Timestamp Authority (Brigalow requires verified HTTPS with pinned signer and CA anchor) |

: Key acronyms and domain terminology.
