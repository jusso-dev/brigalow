# Microsoft Azure hosting architecture

Brigalow supports two Microsoft Azure hosting patterns depending on whether the organisation delegates key custody to **Azure Artifact Signing** (managed Microsoft service with 72-hour rotating keys) or retains hardware key custody in **Azure Dedicated HSM** / an **ExpressRoute-connected on-premises HSM**:

| Attribute | Pattern A: Single-VM Bicep Reference (`deploy/azure/main.bicep`) | Pattern B: Enterprise Hub-and-Spoke & Private AKS (`deploy/azure/aks/`) |
|---|---|---|
| **Primary key backend** | `artifact_signing` (Azure Artifact Signing certificate profile) | `pkcs11` (Azure Dedicated HSM or ExpressRoute on-prem HSM) |
| **Compute runtime** | Single Trusted Launch Ubuntu 24.04 VM (`Standard_D2s_v5`) running `deploy/production/compose.yml` via `brigalow-boot.py` | Private AKS cluster running `deploy/helm/brigalow` (`replicas: 1`, `Recreate`) + `values-aks.yaml` |
| **TLS edge & egress** | `nginx-unprivileged` on VM (`:443 -> :8443`), NSG restricted to single `httpsSourceCidr` | Application Gateway (WAF v2) + AKS App Routing NGINX + Azure Firewall Premium UDR egress |
| **Secret delivery** | User-Assigned Managed Identity reads private-endpoint Key Vault at boot into tmpfs (`/run/brigalow`) | Secrets Store CSI Driver / operator sync from private-endpoint Key Vault into runtime K8s Secret -> `emptyDir: Memory` |
| **Container registry** | Operator registry pullable anonymously by digest (`@sha256:...`) | Private Azure Container Registry (ACR Premium) with Private Endpoint and `AcrPull` identity |
| **Signed audit checkpoints** | Not available (no PKCS#11 HSM configured; `brig audit verify` checks chain integrity only) | Supported via dedicated HSM partition (`brigalow-audit`) + off-host WORM Storage Account |
| **Qualification state** | Offline-validated (`az bicep build`, `az bicep lint`, `deploy/azure/test_azure.py`); not yet live-deployed | Offline-validated (`helm template`, `deploy/on-prem/test_on_prem.py`); not yet live-deployed |

: Comparison of Microsoft Azure hosting patterns for Brigalow.

## Pattern A: Azure Reference Deployment (Bicep + Artifact Signing)

The primary Azure reference in `deploy/azure/` deploys a complete, single-instance Brigalow control plane into one Azure Resource Group using modular Bicep templates (`main.bicep`, `tsa.bicep`, and `modules/{network,postgres,keyvault,signing,vm}.bicep`).

::: landscape
![Brigalow on Microsoft Azure reference deployment architecture using official Azure icons: single-instance Trusted Launch VM running nginx-unprivileged and brigalow-server, User-Assigned Managed Identity and IMDS, private VNet with three NSG-segmented subnets, private PostgreSQL Flexible Server, private-endpoint Key Vault, separate Operator Key Vault, temporary bootstrap admin VM, and Azure Artifact Signing.](../diagrams/drawio/export/02-azure-deployment-architecture.png)
:::

### Bicep module and resource inventory

| Bicep module | Azure resources provisioned | Enforced security posture |
|---|---|---|
| `main.bicep` | `Microsoft.ManagedIdentity/userAssignedIdentities` (`<prefix>-id`) | Attached to `<prefix>-vm` only; granted exactly two least-privilege RBAC roles and zero owner DB access |
| `modules/network.bicep` | VNet (`10.40.0.0/16`), 3 subnets (`vm`, `postgres` delegated, `endpoints`), 3 NSGs | Default-deny inbound (priority 4000) on all subnets. `vm` admits TCP 443 from `httpsSourceCidr` only (SSH 22 disabled by default). `postgres` admits TCP 5432 from `vm` subnet only. `endpoints` admits TCP 443 from `vm` subnet only |
| `modules/postgres.bicep` | PostgreSQL Flexible Server v16 (`Standard_B1ms`, 32 GiB, 14-day backup), `brigalow` DB, Private DNS Zone (`*.private.postgres.database.azure.com`) | `publicNetworkAccess: Disabled`, `require_secure_transport: on`, `ssl_min_protocol_version: TLSv1.2`, password auth only (`brigalow_owner` never reaches Key Vault or VM) |
| `modules/keyvault.bicep` | Key Vault (`standard`), 10 secrets, Private Endpoint (`<prefix>-kv-pe`), Private DNS Zone (`privatelink.vaultcore.azure.net`), `Key Vault Secrets User` RBAC | `enableRbacAuthorization: true`, `enablePurgeProtection: true`, 90-day soft delete, `publicNetworkAccess: Disabled`, `networkAcls.defaultAction: Deny`, `bypass: None` |
| `modules/signing.bicep` | `Microsoft.CodeSigning/codeSigningAccounts@2025-10-13`, `certificateProfiles`, `Artifact Signing Certificate Profile Signer` RBAC | Refuses `PrivateTrustCIPolicy` (lacks code-signing EKU). Role scoped strictly to the single certificate profile |
| `modules/vm.bicep` | Static Standard Public IP, NIC, Trusted Launch Ubuntu 24.04 VM (`Standard_D2s_v5`, `Premium_LRS`) | Secure Boot + vTPM enabled, password SSH disabled, automatic platform patching, cloud-init embeds `compose.yml`, `nginx.conf`, `production.py`, and `brigalow-boot.py` unchanged (verified byte-for-byte by `test_azure.py`) |

: Azure Bicep module inventory and built-in security controls.

### Boot-time secret materialisation and owner isolation

No secret is ever stored in `main.bicepparam` (which is git-ignored) or in VM cloud-init (`customData`):

1. At deployment time, `main.bicepparam` pulls five `@secure()` values (`postgresAdministratorPassword`, `dbRuntimePassword`, `loginStateKey`, `tlsCertificatePem`, `tlsPrivateKeyPem`) from a **pre-existing Operator Key Vault** via `az.getSecret(...)`.
2. `modules/postgres.bicep` receives `postgresAdministratorPassword` solely to create the server. It is **never written** to the Brigalow Key Vault or the VM.
3. On every VM boot, `brigalow.service` executes `/usr/bin/python3 -I /opt/brigalow/brigalow-boot.py` once (`TimeoutStartSec=1800`, `Restart=no`). `brigalow-boot.py` authenticates to Azure IMDS (`169.254.169.254`) using `<prefix>-id`, reads the 10 runtime secrets over the Key Vault Private Endpoint, validates the immutable `@sha256:` image digest and 32-byte base64 login key, and writes them as `0600` regular files into memory-backed tmpfs directories (`/run/brigalow/config` owned by UID `10001`, `/run/brigalow/tls` owned by UID `101`).
4. `brigalow-boot.py` invokes `scripts/production.py` so the identical Compose file, ownership, mode, and digest guards apply on Azure as on-premises.
5. Database bootstrap (`brigalow-admin migrate`, creating the restricted `brigalow_runtime` login, and `brigalow-admin org-create`) runs from a **temporary admin VM** created in the `vm` subnet with **no Managed Identity**, and deleted immediately after Phase 5.

### Azure Artifact Signing rotating-key verification (`AT-AZ-01`)

Because Microsoft rotates Artifact Signing keys daily and issues 72-hour leaf certificates, Brigalow cannot pin a static leaf public key. Instead, the `artifact_signing` backend enforces strict per-operation fail-closed verification (`brigalow-crypto::rotating::verify`):

- Endpoints are restricted to `https://<region>.codesigning.azure.net` (built-in WebPKI roots, no proxies, no redirects; `*.artifactsigning.azure.net` is refused until Microsoft documents it as the signing data plane).
- Exactly one `POST` is sent per signing request with bounded polling (≤ 25 s total). Timeouts, disconnects, redirects, or operation-ID mismatches fail closed with zero automatic retries and record the operation ID for reconciliation.
- Every returned certificate bundle must contain exactly one non-CA RSA-3072 leaf valid at the current clock, carrying `digitalSignature`, `id-kp-codeSigning`, and the exact operator-pinned profile EKU under `1.3.6.1.4.1.311.97.*` (shared prefixes such as `.1.0`, `.1.3.1`, and `.1.4.1` are refused at startup).
- `rustls-webpki` validates the chain to the single operator-pinned root DER (retrieved out of band via `Get-AzArtifactSigningCertificateRoot` and cross-checked independently).
- RustCrypto (`rsa`) verifies the `RSASSA-PKCS1-v1_5` SHA-256 signature over the exact submitted digest (or CMS signed attributes) before persisting or returning output.

::: important
**Timestamps and regional availability.** Microsoft's timestamp service (`http://timestamp.acs.microsoft.com`) is HTTP-only and therefore refused by Brigalow. Because Artifact Signing leaves expire after 72 hours, operators who require long-term signature validity must either configure an operator-trusted **HTTPS RFC 3161 TSA** (`tsaUrl`, `tsaSignerDerBase64`, `tsaAnchorDerBase64`) or apply timestamps downstream with a trusted tool. As of 13-11-2026, Azure Artifact Signing is not offered in Australian Azure regions; all Bicep resources deploy into the selected Artifact Signing region, so confirm data-residency acceptability before deployment.
:::

## Pattern B: Enterprise Hub-and-Spoke, Private AKS & Dedicated HSM

Organisations operating inside a regulated Azure landing zone — or requiring **HSM-signed audit checkpoints**, **Australian data residency**, **private ACR pulls**, or **Zero-Public-IP workloads** — deploy Brigalow onto a private **Azure Kubernetes Service (AKS)** cluster using `deploy/helm/brigalow` with the `deploy/azure/aks/values-aks.yaml` overlay.

::: landscape
![Brigalow on Microsoft Azure enterprise hub-and-spoke architecture using official Azure icons: Hub VNet with Application Gateway WAF v2, Azure Firewall Premium, Azure Bastion, Microsoft Entra ID Conditional Access, and ExpressRoute; Spoke VNet with single-replica Private AKS cluster, Antrea/Cilium NetworkPolicy, Private ACR, Private Key Vault, Private PostgreSQL Flexible Server, and Azure Dedicated HSM; plus Azure Monitor, Log Analytics, Microsoft Sentinel, WORM Immutable Storage, and Backup Vault.](../diagrams/drawio/export/03-azure-enterprise-aks-hsm.png)
:::

### Key architectural additions in the enterprise Azure topology

1. **Zero public workload exposure:** Application Gateway (WAF v2) terminates external TLS 1.2/1.3, enforces the 64 KiB body cap and zero-retry policy, and strips OIDC query strings from edge logs. All egress from AKS routes through Azure Firewall Premium via a User-Defined Route (UDR) allowing only pinned OIDC issuers, JWKS endpoints, HTTPS TSAs, and pre-sign gates.
2. **Private AKS with single-replica enforcement:** `values-aks.yaml` sets `replicas: 1`, maps `networkPolicy.ingressNamespace: app-routing-system` (`app: nginx`), explicitly clears the chart's default `ingress-nginx` labels, and enumerates exact CIDR/port egress rules enforced by Azure CNI Powered by Cilium.
3. **Hardware custody and audit checkpoints:** Connecting AKS over a private subnet to **Azure Dedicated HSM** (or over ExpressRoute to an on-premises network HSM) restores full PKCS#11 custody — enabling P-256/RSA-3072 policy keys, optional `brigalow-ca` short-lived certificates, and HSM-signed `brigalow-audit` checkpoints exported to an immutable WORM Azure Storage Account in a separate subscription.
4. **Centralised SIEM and Bastion operations:** Azure Bastion eliminates public SSH completely. Diagnostic logs from Application Gateway, Azure Firewall, Key Vault, PostgreSQL, and AKS feed Log Analytics and Microsoft Sentinel for correlation of Key Vault secret reads, RBAC changes, `429` rate-limit exhaustions, and NSG denials.
