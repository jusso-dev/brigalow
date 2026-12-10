# Brigalow developer guide

Engineering handbook for contributors, security reviewers, and platform teams extending, testing, auditing, and packaging **Brigalow** and maintaining its branded architecture documentation.

## Document control

| Item | Value |
|---|---|
| Document | Brigalow Developer Guide |
| Version | 1.0 |
| Date | 10-12-2026 |
| Audience | Rust engineers, security reviewers, CI/CD and release engineers |
| Companion docs | Solution Design Document, Deployment Guide, Administrator SOPs |

## Contents

1. Repository layout and Cargo workspace architecture
2. Non-negotiable engineering and security invariants
3. Local development and acceptance test harness
4. Offline deployment and infrastructure test suites
5. Extending Brigalow safely (backends, policies, migrations, routes)
6. Parser fuzzing and dependency audit gates
7. Maintaining and rebuilding branded diagrams and documentation

## 1. Repository layout and Cargo workspace architecture

```text
brigalow/
├── crates/
│   ├── brigalow-core/      # Pure, I/O-free domain types, policy, RBAC, audit chain
│   ├── brigalow-crypto/    # KeyBackend trait, PKCS#11, rotating::verify, CMS, RFC 3161
│   ├── brigalow-postgres/  # Narrow re-export facade over sqlx-core + sqlx-postgres (no SQLite)
│   ├── brigalow-store/     # PostgreSQL persistence, forced RLS, embedded SQLx migrations
│   ├── brigalow-server/    # Axum HTTP API, Askama UI, OIDC, gates, admin/audit/ca CLIs
│   ├── brig/               # End-user and CI CLI (local SHA-256 hashing, offline audit verify)
│   └── brigalow-pkcs11/    # Client C ABI provider for osslsigncode, jsign, cosign, GPG
├── deploy/
│   ├── azure/              # Bicep reference (VM + Artifact Signing) & aks/ Helm overlay
│   ├── on-prem/            # rhel-podman/ (UBI 9 + Quadlet), vmware-tanzu/ (TKG), test_on_prem.py
│   ├── helm/brigalow/      # Single-replica hardened Helm chart (enforces replicas=1 & NetworkPolicy)
│   ├── production/         # Docker Compose + nginx-unprivileged TLS proxy reference
│   └── dev/                # Disposable Compose acceptance harness (Postgres, SoftHSM2, IdP, TSA, mocks)
├── docs/
│   ├── design/             # Solution Design Document source + Brigalow brand CSS/Lua/Word generator
│   ├── admin/              # Deployment Guide, Admin SOPs, Developer Guide Markdown sources
│   ├── diagrams/drawio/    # Deterministic build_drawio.py (real Azure icons) + export.sh
│   ├── artefacts/          # Numbered figure artefact pack (PNG/SVG/drawio + CSV/MD/XLSX registers)
│   └── runbooks/           # Step-by-step operator runbooks (azure-first-deployment.md)
├── scripts/                # e2e.py, production.py, test_helm.py, backup_restore.py, operator_release.py
└── tools/docs/             # Branded PDF/DOCX and artefact-pack build scripts
```

## 2. Non-negotiable engineering and security invariants

Every pull request must uphold the binding rules in `AGENTS.md` and `docs/product/scope.md`:

1. **`brigalow-core` stays free of I/O:** No filesystem, network, clock, or database crates may enter `brigalow-core`.
2. **Never hand-roll cryptography:** Use vetted crates recorded in `docs/decisions/0002-stack.md` and `0003-dependency-audit.md` (`RustCrypto`, `x509-cert`, `cms`, `rustls-webpki`, `aws-lc-rs`, `cryptoki`) or HSM mechanisms.
3. **Permanent non-features:** Never introduce a private key export path, a bulk-approve endpoint/button, or a silent HSM-to-software fallback.
4. **Honest trust claims:** Never claim public trust, FIPS validation, or compliance certification in code, UI, or docs.
5. **No real external accounts or secrets in tests:** Generate all test keys, certificates, and credentials at test time; contact zero real CAs or cloud accounts during CI.
6. **Pin GitHub Actions by full commit SHA:** Mutable version tags are forbidden in `.github/workflows/`.
7. **Security controls ship with the feature:** Every new route must be registered in the tenant route table so `AT-TEN-01` automatically tests cross-tenant `404` isolation, and every state mutation must append to the audit chain in the same transaction.

## 3. Local development and acceptance test harness

### Fast local checks (no containers required)

```bash
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace
```

### Full end-to-end acceptance suite (`AT-OPS`, `AT-AUD`, `AT-TEN`, `AT-ID`, `AT-HA-01`, `AT-KEY`, `AT-POL`, `AT-SIGN`, `AT-APR`, `AT-REL`, `AT-GATE`, `AT-ATT`, `AT-INT`, `AT-CA`, `AT-AZ-01`, `AT-PUB-01`)

```bash
# Supply an explicit Docker context (e.g. orbstack or default)
scripts/e2e.sh --context orbstack
```

The harness generates ephemeral TLS certificates and passwords, launches disposable PostgreSQL, SoftHSM2, test OIDC IdP, test RFC 3161 TSA, mock pre-sign gate, mock Azure Artifact Signing, and mock CSC containers inside an isolated network, runs all Rust integration suites plus native tool tests (`osslsigncode`, `jsign`, `cosign`, `gpg`) and `backup_restore.py`, and tears everything down automatically.

## 4. Offline deployment and infrastructure test suites

Run all offline hosting and packaging checks (zero cloud accounts or live clusters contacted):

```bash
python3 deploy/azure/test_azure.py
python3 deploy/on-prem/test_on_prem.py
python3 scripts/test_helm.py
python3 scripts/test_production.py
python3 scripts/test_release.py
python3 actions/sign/test_sign.py
```

When modifying `deploy/azure/main.bicep` or its modules, also validate with:

```bash
az bicep build --file deploy/azure/main.bicep --stdout > /dev/null
az bicep lint --file deploy/azure/main.bicep
```

## 5. Extending Brigalow safely (backends, policies, migrations, routes)

- **Adding a key backend:** Implement the `KeyBackend` trait in `brigalow-crypto` (or follow the `rotating::verify` pattern for rotating-key remote services). Enforce `mode = "production"` guards, bounded timeouts, disabled redirects/proxies, and independent RustCrypto verification before persistence.
- **Adding a database migration:** Add a new sequential SQL file under `crates/brigalow-store/migrations/`. Every tenant table must include `org_id`, composite foreign keys, `ENABLE ROW LEVEL SECURITY`, `FORCE ROW LEVEL SECURITY`, explicit policies for `brigalow_app`, and zero `UPDATE`/`DELETE` grants on append-only audit tables. Never modify an already-applied migration checksum.
- **Adding an HTTP route:** Register every tenant route in the central router registry so `AT-TEN-01` automatically verifies cross-tenant `404` isolation, enforce CSRF + `Origin` checks on cookie mutations, and keep Askama templates strictly auto-escaped with zero inline scripts or styles.

## 6. Parser fuzzing and dependency audit gates

- **Dependency audit (`ADR 0003`):** Both `Cargo.lock` and `fuzz/Cargo.lock` must pass `cargo audit --deny warnings` with zero advisory exceptions.
- **Bounded parser fuzzing:** Application code builds on stable Rust; fuzzing uses nightly Rust + pinned `cargo-fuzz 0.13.2`:
  ```bash
  BRIGALOW_FUZZ_SECONDS=30 python3 scripts/fuzz.py
  ```
  Targets cover request/policy JSON, X.509/CMS/CSR parsers, and audit/checkpoint parsing with 64 KiB input caps.

## 7. Maintaining and rebuilding branded diagrams and documentation

All formal architecture and operational documents are authored as clean Markdown in `docs/design/` and `docs/admin/`, styled with Brigalow's Ember-Graphite design system (`docs/design/style.css`, `template.html`, `make_reference_docx.py`, `docx.lua`), and compiled to deterministic A4 PDFs, editable Word `.docx` files, vector SVGs, 2x PNGs, editable `.drawio` diagrams, and a verified artefact pack.

### Prerequisites

- Python 3.11+
- `draw.io` desktop CLI (`brew install --cask drawio` on macOS)
- `pandoc` 3.x and `weasyprint` (`brew install pandoc weasyprint`)

### Rebuild commands

```bash
# Rebuild everything in one command (diagrams + SDD + Admin guides + artefact pack)
tools/docs/build-all.sh

# Or run individual stages:
# 1. Regenerate all 8 editable .drawio diagrams (real Azure icons) + SVG & 2x PNG exports
docs/diagrams/drawio/export.sh

# 2. Build the Solution Design Document (PDF + editable DOCX)
tools/docs/build-doc.sh docs/design Brigalow-Solution-Design-Document

# 3. Build Deployment Guide, Administrator SOPs, and Developer Guide (PDF + DOCX)
python3 tools/docs/build-admin-docs.py

# 4. Build and verify the numbered figure artefact pack (CSV, Markdown, XLSX, PDF/DOCX caption check)
python3 tools/docs/build-artefact-pack.py --check
```
