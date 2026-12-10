# On-premises hosting architecture

Brigalow is built to run entirely inside customer-owned data centres — including **fully air-gapped networks** with zero SaaS or cloud dependencies. All on-premises references enforce the identical production invariants: single instance (`replicas: 1`), immutable `@sha256:` image digests, UID `10001` non-root execution, read-only root filesystems, dropped Linux capabilities, `0700`/`0600` tmpfs secrets, TLS `verify-full` to PostgreSQL, and operator-supplied **PKCS#11 HSM** custody with zero software fallback.

| On-premises model | Repository path | Container / orchestration runtime | Ingress & network control | Ideal use case |
|---|---|---|---|---|
| **RHEL 9 Containers (Podman Quadlet)** | `deploy/on-prem/rhel-podman/` | Podman 4.4+ systemd Quadlet on RHEL 9 (`Containerfile.ubi9` UBI 9 Minimal) | `firewalld` + `nginx-unprivileged` + SELinux `Enforcing` (`:ro,Z`) | Enterprise Linux estates, defence/government air-gapped enclaves, teams avoiding Kubernetes complexity |
| **VMware vSphere with Tanzu (TKG / TKGs)** | `deploy/on-prem/vmware-tanzu/` | Tanzu Kubernetes Grid + `deploy/helm/brigalow` (`replicas: 1`, `Recreate`) | NSX ALB (Avi) + Contour `HTTPProxy` + Antrea CNI `NetworkPolicy` + PSA `restricted` | Standardised VMware SDDC / private cloud estates running Harbor and Tanzu packages |
| **Hardened Linux Docker Compose** | `deploy/production/` | Docker Engine + `scripts/production.py` input guard | `nginx-unprivileged` TLS proxy + host firewall | Dedicated Linux signing appliances and streamlined single-host deployments |

: Comparison of Brigalow on-premises hosting models.

## Pattern 1: Red Hat Enterprise Linux 9 Containers (Podman Quadlet)

RHEL 9 with **Podman Quadlet** runs rootless or systemd-isolated OCI containers without a privileged Docker daemon, integrates natively with **SELinux Enforcing** and **firewalld**, and pairs cleanly with vendor PKCS#11 HSM client RPMs built onto Red Hat Universal Base Image 9 Minimal (`Containerfile.ubi9`).

::: landscape
![Brigalow on-premises RHEL 9 Podman Quadlet architecture: Corporate and Build VLAN with staff, CI runners, corporate OIDC IdP, internal OCI registry, secret manager, and optional enterprise LB; hardened RHEL 9 host running firewalld, systemd Quadlet internal Podman network, nginx-unprivileged TLS proxy, and brigalow-server (UBI 9 + vendor PKCS#11); separate offline admin host for brigalow-admin, brigalow-audit, and brigalow-ca; and segmented PostgreSQL, HSM, internal TSA, and immutable audit VLANs.](../diagrams/drawio/export/04-onprem-rhel-podman-architecture.png)
:::

### RHEL 9 container and host security controls

- **Red Hat UBI 9 HSM image (`Containerfile.ubi9`):** Multi-stage build copies reviewed Brigalow binaries (`brigalow-server`, `brigalow-admin`, `brigalow-audit`, `brigalow-ca`, `brig`) onto a digest-pinned `registry.access.redhat.com/ubi9/ubi-minimal@sha256:...` base, installs `ca-certificates` and the operator's licensed vendor PKCS#11 client library (e.g. Thales Luna `libCryptoki2_64.so`, Entrust `libcknfast.so`, Utimaco `libcs_pkcs11_R3.so`, or YubiHSM2 `yubihsm_pkcs11.so`), excludes compilers/curl/SoftHSM2, and executes as `USER 10001:10001`.
- **Systemd Quadlet units (`quadlet/`):**
  - `brigalow-control-plane.network` isolates container-to-container traffic so `brigalow-server` publishes **zero host ports**.
  - `brigalow-server.container` enforces `User=10001:10001`, `ReadOnly=true`, `DropCapability=ALL`, `NoNewPrivileges=true`, `PidsLimit=128`, `Tmpfs=/tmp` (`noexec,nosuid,size=16m`), `TimeoutStopSec=40`, native `HealthCmd=/usr/local/bin/brigalow-server --healthcheck`, and `:ro,Z` SELinux private MCS volume relabelling.
  - `brigalow-proxy.container` runs digest-pinned `nginx-unprivileged` (`User=101:101`) reusing `deploy/production/nginx.conf` unchanged (TLS 1.2/1.3, 64 KiB body limit, 10 req/s rate limit, 30 concurrent connections, access/error logs disabled to prevent OIDC code capture, `proxy_next_upstream off`).
- **Preflight guard (`brigalow-preflight.py`):** Executed prior to `systemctl start`, verifying immutable `@sha256:` image digests, `0700`/`0600` regular non-symlink tmpfs files under `/run/brigalow/config` (UID `10001`) and `/run/brigalow/tls` (UID `101`), `mode = "production"`, refusal of `software` and `SoftHSM`, and absence of inline secrets in `config.toml`.
- **Air-gapped image transfer:** Operators mirror both the operator HSM image and `nginx-unprivileged` into an internal registry (Quay, Harbor, or Artifactory) via `skopeo copy` and verify digest parity before updating Quadlet units.

## Pattern 2: VMware vSphere with Tanzu (TKG / TKGs)

Organisations standardising on **VMware vSphere with Tanzu** (Supervisor Clusters and TKG workload clusters) deploy Brigalow via the repository's hardened Helm chart (`deploy/helm/brigalow`) combined with the Tanzu-specific overlay and manifests in `deploy/on-prem/vmware-tanzu/`.

::: landscape
![Brigalow on-premises VMware vSphere with Tanzu (TKG / TKGs) architecture: clients and CI runners entering via VMware NSX ALB (Avi) and Contour HTTPProxy (TLS 1.2+, retryPolicy=0), into the restricted-PSA brigalow namespace running the single-replica Helm release behind Antrea CNI default-deny NetworkPolicy, Harbor private registry, external secret sync, separate one-shot migration Job, and dedicated PostgreSQL, Network HSM, internal TSA, off-host audit, and enterprise SIEM VLANs.](../diagrams/drawio/export/05-onprem-vmware-tanzu-architecture.png)
:::

### VMware Tanzu integration design

| Tanzu platform layer | Artefact in `deploy/on-prem/vmware-tanzu/` | Enforced control |
|---|---|---|
| **Namespace & Pod Security** | `namespace-psa.yaml` | Enforces Kubernetes Pod Security Admission `restricted` (`enforce`, `audit`, and `warn`), matching the chart's `runAsNonRoot`, UID `10001`, `RuntimeDefault` seccomp, `readOnlyRootFilesystem`, and `drop: [ALL]` |
| **Ingress (Contour / Envoy + NSX ALB)** | `contour-httpproxy.yaml` | Terminates TLS 1.2/1.3 with HSTS, enforces 30s response / 15s idle timeouts, strips caller-supplied forwarding headers (`X-Forwarded-Host`, `X-Original-URL`, `X-Rewrite-URL`), and sets `retryPolicy.count: 0` so timed-out signing intents are never retried |
| **CNI Micro-Segmentation (Antrea)** | `values-tanzu.yaml` | Configures the Helm chart's default-deny `NetworkPolicy` to admit TCP 8080 strictly from namespace `tanzu-system-ingress` (`app: envoy`, clearing default `ingress-nginx` labels) and restricts egress solely to `kube-dns` (53), PostgreSQL (5432), Network HSM (e.g. NTLS 1792), and corporate OIDC/TSA/gates (443) |
| **Secret Materialisation** | `deploy/helm/brigalow/templates/deployment.yaml` | Runtime-only Secret (`brigalow-runtime-secret`) mounted read-only into an `initContainer` (`private-config`) that copies projected symlinks into regular `0600` files on an `emptyDir: Memory` (4 MiB) volume; `automountServiceAccountToken: false` |
| **Database Migrations** | `migrate-job.yaml` | One-shot `brigalow-admin migrate` Job (`backoffLimit: 0`, `ttlSecondsAfterFinished: 600`) run only while the Deployment is scaled to `0`, using a temporary owner Secret deleted immediately upon completion |
| **Registry & Supply Chain** | Harbor Private Registry | Stores the operator-built HSM image scanned by Trivy; Helm rejects any image reference lacking an immutable `@sha256:<64 hex>` digest |

: VMware Tanzu TKG/TKGs component mapping and security controls.

## Hardware Security Module (HSM) custody and Private CA isolation

Across every on-premises topology, Brigalow interacts with the HSM exclusively through OASIS PKCS#11 (`cryptoki`):

1. **Three isolated HSM partitions:** Operators provision separate tokens/partitions (with distinct PIN files) for:
   - **Partition 1 (Signing keys):** RSA-3072 and ECDSA P-256 keys bound to `test` and `release` policies. Brigalow verifies `CKA_SENSITIVE=true` and `CKA_EXTRACTABLE=false` immediately after key generation.
   - **Partition 2 (Audit checkpoint key):** Dedicated P-256 or RSA-3072 key used exclusively by `brigalow-audit` (never registered as a signing policy key).
   - **Partition 3 (Optional Private CA intermediate):** Dedicated token used exclusively by the out-of-band `brigalow-ca` operator CLI (root CA remains air-gapped/offline), issuing 72-hour short-lived code-signing leaves under an operator-owned IANA PEN OID arc and publishing 24-hour CRLs.
2. **Network HSM protocols and timeouts:** Supported network HSMs (Thales Luna NTLS TCP 1792, Entrust nShield hardserver TCP 9004, Utimaco CryptoServer TCP 3001) must have explicit vendor-library transport timeouts configured. Because native PKCS#11 C calls cannot be forcibly cancelled safely, `brigalow-server` uses a non-blocking session lock for `/healthz` probes so a stalled HSM marks readiness unhealthy without queuing unbounded health checks behind a hung device.
3. **Offline verification and air-gapped operation:** Build machines running `brig` or `brigalow-pkcs11` need HTTPS reachability only to Brigalow's TLS proxy. Internal RFC 3161 TSAs, corporate OIDC IdPs, and HMAC pre-sign gates can all run entirely on private RFC 1918 networks with operator-pinned CA bundles (`tls_ca_file`).
