# Identity, security controls, and threat model

## Trust boundaries and RBAC architecture

Brigalow's security posture is structured around seven explicit STRIDE trust boundaries (`B1`–`B7`) and six deny-by-default RBAC roles enforced inside `brigalow-core` rather than solely in the web UI. Cross-tenant requests against another organisation's object IDs always return `404 Not Found` (never `403`), preventing cross-tenant existence leaks.

::: landscape
![Brigalow identity, RBAC separation of duties, and STRIDE trust boundaries (B1–B7), showing human OIDC + PKCE with encrypted shared login state, workload OIDC, core-enforced role separation, PostgreSQL forced RLS, Azure IMDS isolation, and mapping to threats T1–T21.](../diagrams/drawio/export/07-identity-rbac-trust-boundaries.png)
:::

## Authentication and identity controls

### Human OIDC with PKCE and encrypted shared login state (`ADR 0004`)

- Human operators authenticate via standards-compliant **OpenID Connect Authorisation Code + S256 PKCE** (`RFC 7636`, OS-random 32-byte verifiers, RustCrypto SHA-256, unpadded base64url, `url` crate parameter encoding).
- ID tokens are verified with `jsonwebtoken` / `aws-lc-rs` (RS256) enforcing exact pinned issuer, single audience, `exp`, `nbf`, integer `iat` (30-second future clock tolerance), `sub`, matching `nonce`, and `azp` when present. Duplicate `kid` entries, unsupported JWT `typ`/`crit` headers, and incompatible JWK usages fail closed. Unknown token issuers never trigger outbound discovery or JWKS network calls.
- Pending browser logins are stored in PostgreSQL under forced tenant RLS, sealed with **AES-256-GCM** (`aws-lc-rs` `RandomizedNonceKey`) using a dedicated 256-bit operator secret file (`[login_keys]`, `0600` regular non-symlink, base64 of 32 bytes). Associated data (AAD) binds version, `org_id`, provider, SHA-256 state hash, SHA-256 browser-binding cookie hash, expiry, and key ID — preventing ciphertext replay or cross-tenant/cross-browser swaps.
- Bounds: 1,024 live pending rows per tenant, 4,096 global, 2^31 seals per key ID, 5-minute DB-clock TTL. Up to 4 `previous` keys enable zero-downtime key rotation across restarts.
- Session cookies carry `Secure; HttpOnly; SameSite=Strict; Path=/`. Because `SameSite=Strict` cookies are withheld on cross-site IdP redirects, the callback renders an escaped same-origin completion form enforcing `Origin` and browser-bound state checks. All state-changing forms and cookie-authenticated JSON routes enforce `Origin` plus constant-time CSRF verification.

### Workload OIDC (GitHub Actions and GitLab CI) and scoped API tokens

| Caller type | Verification rules | Policy scope |
|---|---|---|
| **GitHub Actions OIDC** | Pinned HTTPS `issuer` & `jwks_url` (60s cache, ≤ 32 keys, no redirects), exact `aud = brigalow:<org>`, lifetime ≤ 3,600 s, verified claims (`repository`, `ref`, `workflow`, `environment`, `ref_protected`) | `test` and `release` policies, DSSE provenance (`AT-ID-02`, `AT-ATT-01`) |
| **GitLab CI OIDC** | Explicitly configured `provider = "gitlab"` on authority; exact issuer-scoped `project_id`/`project_path` and `job_project_id`/`job_project_path`, fully-qualified `ref_path` matching `ref_type`/`ref`, `ref_protected = "true"`, allow-listed `pipeline_source` (MR/PR sources forbidden), 40/64-char hex `sha` | **`test` purpose only without DSSE provenance**; `release` and attestation reject (`provider_purpose`, `AT-ID-04`) |
| **Scoped API tokens** | 256 random bits, stored exclusively as SHA-256 digests, mandatory expiry (≤ 30 days), scoped to one project and one policy, audited revocation | Policies without OIDC-claim requirements (`test` only; `release` policies require verified OIDC claims) |

: Workload authentication profiles and enforced scope boundaries.

## Separation of duties and multi-tenant isolation

1. **KeyCustodian isolation:** Any principal holding `KeyCustodian` (even combined with `OrgAdmin` or `Approver`) is refused signing submission, approval decisions, and API token issuance.
2. **Requester exclusion:** The verified submitter of a request cannot approve it. If excluding the requester leaves fewer eligible approvers than the policy quorum *k*, Brigalow rejects the submission immediately (`approval_quorum_unreachable`).
3. **Purpose binding:** `release` keys cannot bind to `test` policies; `software` keys and `untrusted` certificates cannot bind to `release` policies. Purpose parity is enforced both at policy creation and again from persisted database rows at signing time.
4. **PostgreSQL Forced RLS:** Every tenant table carries `org_id` and `FORCE ROW LEVEL SECURITY` with composite foreign keys preventing cross-tenant references. The server runtime refuses to start if its database login is a superuser, has `BYPASSRLS`, `CREATEDB`, `CREATEROLE`, owns Brigalow tables, or is not a member of `brigalow_app`.

## STRIDE threat register (`T1`–`T21`)

| ID | Threat | STRIDE | Implemented control | Acceptance test |
|---|---|---|---|---|
| **T1** | Private key theft from build agent or laptop | I | Digest-only submission; non-extractable HSM keys (`CKA_EXTRACTABLE=false`); no export API | `AT-KEY-03` |
| **T2** | Compromised CI job requests malicious release signature | S / E | Verified OIDC claim rules (`repo`, `ref`, `workflow`, `environment`, `ref_protected=true`); optional approvals and gates | `AT-POL-02`, `AT-POL-03` |
| **T3** | Forged CI identity token | S | RS256 JWKS verification, pinned `iss`, `aud`, `exp`, `nbf`; unknown issuers rejected with no outbound call | `AT-ID-02`, `AT-ID-04` |
| **T4** | Token or signing-request replay | S | Short JWT lifetimes (≤ 3,600 s); single-use `request_id` (`409`); exact `aud = brigalow:<org>` | `AT-ID-03` |
| **T5** | Insider self-approves a signing request | E | Requester and custodians excluded in `brigalow-core`, API, and Web UI | `AT-APR-02` |
| **T6** | Approval fatigue / rubber-stamping | E | Full dossier shown (digest, claims, trust tier, gates); no bulk approve; single deny wins | `AT-APR-01` |
| **T7** | Test policy used with a release key | E | Purpose parity checked at policy creation and rechecked from DB rows at sign time | `AT-POL-01` |
| **T8** | Offline key signed outside release window or cap | E | Window bounds and atomic cap decrement serialised under lock in signing-intent transaction | `AT-REL-01`, `AT-REL-02` |
| **T9** | Cross-tenant data access or object enumeration | I | `org_id` + forced RLS + composite FKs; cross-tenant routes return `404` (route-registry tested) | `AT-TEN-01` |
| **T10** | Audit tampering by DB admin or attacker | T / R | RFC 8785 hash chain, insert-only grants, dedicated HSM checkpoints, pinned audit key + external expected head | `AT-AUD-01..03` |
| **T11** | Gate spoofing or outage bypass | S / D | Bidirectional domain-separated HMAC-SHA256 + per-call nonce; timeout/error/redirect fails closed | `AT-GATE-01` |
| **T12** | HSM PIN or DB password leak via config or logs | I | `0600` regular non-symlink secret files; redacted `Debug`; static driver errors; no `/debug`; gitleaks CI | `AT-OPS-01` |
| **T13** | Digest does not match claimed artefact | T | Documented residual risk of digest-only signing; mitigated by verified CI origin, deterministic-rebuild gates, and DSSE | `AT-GATE-02` |
| **T14** | Cryptographic algorithm downgrade | T | Per-policy allow-list; SHA-1 and RSA < 3072 rejected by default | `AT-KEY-02` |
| **T15** | Denial of service by request flood | D | Proxy IP/connection limits + DB-backed per-credential/workload budgets (`429`) + 64 KiB body cap | `AT-OPS-02` |
| **T16** | Software keys accidentally used in production | E / I | `mode = "production"` refuses software backend; `lab` refuses `release` purpose and renders persistent banner | `AT-KEY-01` |
| **T17** | Misleading public-trust claim on private cert | R | Explicit trust-tier labelling (`lab`/`private`/`external-ca`/`untrusted`); supplied roots never become anchors | `AT-CERT-02` |
| **T18** | Compromise of Brigalow's own release artefacts | T | Operator v2 canonical manifest signed via release policy; separately pinned P-256/RSA-3072 key; expected-commit check; pinned CI SHAs | `AT-REL-03` |
| **T19** | Web UI attacks (CSRF, XSS, clickjacking, session theft) | S / T | Askama auto-escaping, CSRF + Origin checks, `SameSite=Strict` cookies, strict CSP (no inline script/style), HSTS, `X-Frame-Options: DENY` | `AT-WEB-01` |
| **T20** | Azure Artifact Signing substituted/forged/foreign-profile reply | S / T | `rotating::verify`: single non-CA RSA-3072 leaf, webpki chain to single pinned root, profile EKU check, RustCrypto signature verification | `AT-AZ-01` |
| **T21** | Azure Managed Identity token theft or IMDS spoofing | S / I | Fixed link-local IMDS URL, `Metadata: true`, no proxy/redirect, bounded timeout/size, in-memory cache, never logged, single-profile RBAC | `AT-AZ-01` |

: Complete STRIDE threat register (`T1`–`T21`) and verified controls.

## Accepted residual risks

1. **Digest-to-artefact binding (`T13`):** By design, Brigalow never inspects whole binaries. Origin rules, deterministic-rebuild pre-sign gates, and claim-bound DSSE provenance reduce — but cannot eliminate — the risk of a compromised build host hashing a substituted binary.
2. **Compromised signing host (`B6`):** An attacker with root execution on the Brigalow host while an HSM session or Azure IMDS endpoint is active can invoke signatures within that host's permissions. Host hardening (read-only containers, SELinux, Trusted Launch, zero co-located workloads), HSM key-usage policies, short release windows, and low signature caps bound the blast radius.
3. **External CA governance:** Public trust and revocation behaviour remain governed by the issuing CA's own controls.
4. **Database write DoS on pending logins:** A malicious DB writer can delete pending OIDC login rows (denial of login), and one tenant's unauthenticated login flood can consume the global 4,096-row pending inventory for 5 minutes unless constrained by ingress rate limits.
