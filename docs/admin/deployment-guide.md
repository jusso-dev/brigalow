# Brigalow deployment guide

This guide provides complete, operator-ready procedures for building, deploying, bootstrapping, hardening, upgrading, and verifying **Brigalow** across both **Microsoft Azure** (Bicep Trusted Launch VM with Azure Artifact Signing, plus Private AKS with Dedicated HSM) and **on-premises** infrastructure (**RHEL 9 Podman Quadlet**, **VMware vSphere with Tanzu TKG/TKGs**, and **hardened Linux Docker Compose**).

> **Assurance boundary:** All deployment templates, Helm overlays, Quadlet units, and preflight guards in this repository are validated offline. Nothing in this repository has been deployed to a production environment or qualified against a specific vendor HSM. Run your organisation's acceptance suite, vendor-HSM qualification, and independent security review before signing production releases. Brigalow claims no public trust, FIPS validation, or compliance certification.

## Document control

| Item | Value |
|---|---|
| Document | Brigalow Deployment Guide |
| Version | 1.0 |
| Date | 10-12-2026 |
| Audience | Azure platform engineers, RHEL/Linux administrators, VMware Tanzu engineers, PKI/HSM custodians |
| Companion docs | Solution Design Document, Administrator SOPs, Developer Guide, `docs/runbooks/azure-first-deployment.md` |

## Contents

1. Hosting options and sizing matrix
2. Universal prerequisites and secret handling rules
3. Building and digest-pinning production images
4. Microsoft Azure deployment (Bicep VM + Artifact Signing)
5. Microsoft Azure enterprise deployment (Private AKS + Dedicated HSM)
6. On-premises deployment: RHEL 9 containers (Podman Quadlet)
7. On-premises deployment: VMware vSphere with Tanzu (TKG / TKGs)
8. On-premises deployment: Hardened Linux Docker Compose
9. Post-deployment verification checklist
10. Upgrades, schema cutovers, and rollback rules
11. Complete configuration and environment variable reference
12. Troubleshooting

## 1. Hosting options and sizing matrix

Select one hosting pattern below based on key custody, data-residency requirements, and your existing infrastructure platform. Every pattern enforces a **single server replica** (`replicas: 1`, `Recreate`) until multi-process signing concurrency (`AT-HA-02`) is implemented.

| Target platform | Repo directory | Key backend | Minimum compute | Database | Signed audit checkpoints |
|---|---|---|---|---|---|
| **Azure Reference VM (Bicep)** | `deploy/azure/` | `artifact_signing` | `Standard_D2s_v5` (2 vCPU, 8 GiB, Trusted Launch) | PostgreSQL Flexible Server 16 (`Standard_B1ms`, 32 GiB) | No (no HSM; export chain off-host) |
| **Azure Private AKS (Helm)** | `deploy/azure/aks/` + `deploy/helm/brigalow/` | `pkcs11` (Dedicated HSM or ExpressRoute HSM) | 1 pod: 500m–2 CPU, 512 MiB–1 GiB RAM | PostgreSQL Flexible Server 16 (private VNet) | Yes (dedicated HSM partition) |
| **On-Prem RHEL 9 Podman Quadlet** | `deploy/on-prem/rhel-podman/` | `pkcs11` (Network HSM or YubiHSM2) | 2 vCPU, 2 GiB RAM (dedicated signing host) | External PostgreSQL 16+ (`verify-full`) | Yes (dedicated HSM partition) |
| **On-Prem VMware Tanzu (TKG/TKGs)** | `deploy/on-prem/vmware-tanzu/` + `deploy/helm/brigalow/` | `pkcs11` (Network HSM over dedicated VLAN) | 1 pod: 500m–2 CPU, 512 MiB–1 GiB RAM | External PostgreSQL 16+ (`verify-full`) | Yes (dedicated HSM partition) |
| **On-Prem Docker Compose** | `deploy/production/` + `scripts/production.py` | `pkcs11` (Vendor HSM) | 2 vCPU, 2 GiB RAM | External PostgreSQL 16+ (`verify-full`) | Yes (dedicated HSM partition) |

## 2. Universal prerequisites and secret handling rules

Before starting any deployment, confirm all prerequisites:

- **PostgreSQL 16+** reachable over TLS 1.2/1.3 with a CA certificate verifying its hostname (`sslmode=verify-full`). Provision two strictly separate logins:
  - `brigalow_owner`: owner/migration role (`CREATEROLE` + `BYPASSRLS` or superuser) used **only** offline via `brigalow-admin`.
  - `brigalow_runtime`: `NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS IN ROLE brigalow_app`.
- **OIDC identity provider (RS256):** A public client configured with **S256 PKCE**, exact redirect `https://<host>/auth/<org>/staff/callback`, and group claims mapped to Brigalow roles (`org_admin`, `key_custodian`, `project_admin`, `approver`, `auditor`). Never combine `key_custodian` with submitting or approving accounts.
- **TLS certificate and private key** valid for `<host>` (matching `public_url` in `identity.json`).
- **256-bit login-state key (`[login_keys]`):** Generate directly into a `0600` file with no trailing newline:

```bash
umask 077
openssl rand -base64 32 | tr -d '\n' > login-key
```

- **Secret hygiene rules:** Never commit secret values, paste them into CLI arguments, place them in `config.toml` or Helm `values.yaml`, or print them in Azure Run Command / CI logs. Always store secrets in `0600` regular non-symlink files inside `0700` tmpfs or memory-backed directories.

## 3. Building and digest-pinning production images

### 3.1 Upstream Debian production image (Azure Artifact Signing or base layer)

Build the `production` target from the root `Dockerfile` using an explicitly named container context. Never deploy the `test-runtime` target (which contains SoftHSM2):

```bash
docker --context default build --target production \
  -t registry.internal/brigalow:v1.0.0 .
docker --context default push registry.internal/brigalow:v1.0.0
docker --context default inspect --format='{{index .RepoDigests 0}}' \
  registry.internal/brigalow:v1.0.0
```

Record the resulting immutable digest reference: `registry.internal/brigalow@sha256:<64-hex>`.

### 3.2 Operator HSM image on Red Hat UBI 9 Minimal (on-premises / AKS PKCS#11)

For PKCS#11 HSM deployments, layer your licensed vendor PKCS#11 client library (Thales Luna, Entrust nShield, Utimaco, or YubiHSM2) onto `deploy/on-prem/rhel-podman/Containerfile.ubi9` (outside the git repo so vendor binaries are never committed), scan with Trivy/Grype, push to your private registry (Quay, Harbor, or ACR), and pin the digest:

```bash
podman build \
  --build-arg BRIGALOW_BASE_IMAGE=registry.internal/brigalow@sha256:<64-hex> \
  --build-arg UBI9_MINIMAL_IMAGE=registry.access.redhat.com/ubi9/ubi-minimal@sha256:<64-hex> \
  -f deploy/on-prem/rhel-podman/Containerfile.ubi9 \
  -t harbor.corp.internal/platform/brigalow-hsm:v1.0.0-ubi9 .

podman push harbor.corp.internal/platform/brigalow-hsm:v1.0.0-ubi9
skopeo inspect --format '{{.Digest}}' \
  docker://harbor.corp.internal/platform/brigalow-hsm:v1.0.0-ubi9
```

For air-gapped enclaves, mirror both the HSM image and `nginxinc/nginx-unprivileged:stable-bookworm@sha256:cd33960e98e93d4d63385790ff7f8f5bf2ca95184c581b7f42ae8aea1139fbfc` via `skopeo copy --all docker://... dir:/media/transfer/...` and verify digests on the target registry.

## 4. Microsoft Azure deployment (Bicep VM + Artifact Signing)

The Azure Bicep reference in `deploy/azure/main.bicep` deploys a single Trusted Launch Ubuntu 24.04 VM, private PostgreSQL Flexible Server, private-endpoint Key Vault, User-Assigned Managed Identity, and Azure Artifact Signing certificate profile.

::: landscape
![Brigalow on Microsoft Azure reference deployment architecture using official Azure icons, matching deploy/azure/main.bicep.](../diagrams/drawio/export/02-azure-deployment-architecture.png)
:::

For the exhaustive checklist with rollback and evidence-capture boxes, pair this section with `docs/runbooks/azure-first-deployment.md`.

### 4.1 Portal prerequisites (billing and identity validation)

1. Choose an Azure region supported by Azure Artifact Signing (e.g. `eastus` / `eus`, `westeurope` / `weu`, `japaneast` / `jpe`; note: none in Australia as of 13-11-2026). All Bicep resources deploy in this region.
2. Create the resource group and register the provider:
   ```bash
   az group create --name <resource-group> --location <region>
   az provider register --namespace Microsoft.CodeSigning
   az provider show --namespace Microsoft.CodeSigning --query registrationState -o tsv
   ```
3. In the Azure Portal, create the **Artifact Signing Account** using the exact `signingAccountName` you will put in `main.bicepparam` (billing starts immediately at creation for the full monthly SKU). Assign yourself **Artifact Signing Identity Verifier** (plus subscription Reader) and complete **Organization Identity Validation** (`Private` for `PrivateTrust` or `Public` for `PublicTrust`/`PublicTrustTest`). Record the resulting `identityValidationId` GUID. Never use `PrivateTrustCIPolicy` (lacks code-signing EKU).

### 4.2 Populate the Operator Key Vault and `main.bicepparam`

1. Enable template deployment on a separate, pre-existing `<operator-vault>`:
   ```bash
   az keyvault update --name <operator-vault> \
     --enabled-for-template-deployment true \
     --query properties.enabledForTemplateDeployment -o tsv
   ```
2. Generate secrets into `0600` files without trailing newlines and upload with `--query id` (never print values):
   ```bash
   mkdir -m 0700 -p ~/brigalow-work && cd ~/brigalow-work && umask 077
   openssl rand -base64 32 | tr -d '\n' > login-state-key
   openssl rand -base64 36 | tr -d '\n' > pg-owner-password
   openssl rand -base64 36 | tr -d '\n' > pg-runtime-password
   # Copy verified full-chain tls.crt and tls.key into ~/brigalow-work
   for pair in brigalow-pg-owner-password:pg-owner-password \
               brigalow-pg-runtime-password:pg-runtime-password \
               brigalow-login-state-key:login-state-key \
               brigalow-tls-crt:tls.crt brigalow-tls-key:tls.key; do
     az keyvault secret set --vault-name <operator-vault> --name "${pair%%:*}" \
       --file "${pair#*:}" --query id -o tsv
   done
   ```
3. Copy `deploy/azure/main.bicepparam.example` to `deploy/azure/main.bicepparam` (`chmod 0600`; git-ignored). Fill every placeholder, keeping `artifactSigningBindings = []` and `artifactSigningRootDerBase64 = '-'` for Deploy 1, and setting `enableSsh = true` + `sshSourceCidr = '<your-ip>/32'` temporarily for Phase 5 bootstrap.
4. Run offline checks before touching Azure:
   ```bash
   az bicep build --file deploy/azure/main.bicep --stdout > /dev/null
   az bicep lint --file deploy/azure/main.bicep
   python3 deploy/azure/test_azure.py
   ```

### 4.3 First deploy and separate owner bootstrap

1. Preview with `what-if` and deploy:
   ```bash
   az deployment group create \
     --resource-group <resource-group> \
     --name brigalow-first-01 \
     --template-file deploy/azure/main.bicep \
     --parameters deploy/azure/main.bicepparam \
     --confirm-with-what-if
   ```
2. Point DNS (`A` record) for `<host>` at the `publicIpAddress` output. Expect the first boot to report `database startup failed` until bootstrap creates `brigalow_runtime`.
3. Create a short-lived admin VM (`<prefix>-admin`) inside the **`vm` subnet** with **no Managed Identity** (`--nsg ""`), install `docker.io` and `postgresql-client`, verify `SELECT rolcreaterole, rolbypassrls FROM pg_roles WHERE rolname = current_user;` returns `t | t`, then execute:
   ```bash
   # Using /run/brigalow-admin/admin.toml with backend = "disabled" and brigalow_owner
   admin migrate
   # In owner psql session:
   # CREATE ROLE brigalow_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS IN ROLE brigalow_app;
   # \password brigalow_runtime   (set to match brigalow-pg-runtime-password)
   admin org-create --org <org-uuid> --name "<Organisation Name>"
   ```
4. Delete `<prefix>-admin` and its public IP immediately, then restart `brigalow.service` on `<prefix>-vm` via Run Command:
   ```bash
   az vm run-command invoke -g <resource-group> -n <prefix>-vm \
     --command-id RunShellScript --scripts 'systemctl restart brigalow.service'
   ```

### 4.4 Out-of-band root/EKU pinning and binding redeploy

1. Temporarily grant yourself **Artifact Signing Certificate Profile Signer** on the profile, retrieve the root DER and profile EKU via `Az.ArtifactSigning` (`Get-AzArtifactSigningCertificateRoot` and `Get-AzArtifactSigningCustomerEku`), cross-check out of band (Microsoft PKI repository for Public Trust; second independent network/session for Private Trust), and **immediately remove your temporary signer role assignment**.
2. Sign in as `org_admin` (`https://<host>/auth/<org>/staff/login`) and create the target project.
3. Update `main.bicepparam` with `artifactSigningRootDerBase64`, `artifactSigningBindings`, optional HTTPS `tsaUrl`/`tsaSignerDerBase64`/`tsaAnchorDerBase64`, and set `enableSsh = false`. Redeploy from the **exact same git commit** (Azure forbids `customData` changes on an existing VM) and restart `brigalow.service`.
4. As `key_custodian`, register and activate the remote key (`POST /v1/orgs/<org>/projects/<project>/keys` with `{"remote_key":"<uuid>","algorithm":"rsa3072","purpose":"release","offline":false}`).

## 5. Microsoft Azure enterprise deployment (Private AKS + Dedicated HSM)

For regulated Azure landing zones requiring Australian data residency, private ACR pulls, zero public workload IPs, or HSM-signed audit checkpoints, deploy onto a private AKS cluster using `deploy/helm/brigalow` + `deploy/azure/aks/values-aks.yaml`.

::: landscape
![Brigalow on Microsoft Azure enterprise hub-and-spoke topology with Private AKS, Application Gateway WAF v2, Azure Firewall Premium, Private ACR, Private Key Vault, PostgreSQL Flexible Server, Dedicated HSM, Microsoft Sentinel, and WORM Immutable Storage.](../diagrams/drawio/export/03-azure-enterprise-aks-hsm.png)
:::

1. Provision a private AKS cluster with **Azure CNI Powered by Cilium** (or Azure NPM) so `NetworkPolicy` is enforced, attached to Private ACR (`AcrPull`) and Private Key Vault (Secrets Store CSI Driver).
2. Apply the restricted namespace (`kubectl apply -f deploy/on-prem/vmware-tanzu/namespace-psa.yaml`) and run the one-shot `brigalow-admin migrate` Job (`migrate-job.yaml`, adapted with your ACR digest) while no server pod is running; delete the temporary owner Secret immediately.
3. Edit `deploy/azure/aks/values-aks.yaml` to match your PostgreSQL, Dedicated HSM (or ExpressRoute HSM), and Azure Firewall egress CIDRs, then install:
   ```bash
   helm upgrade --install brigalow deploy/helm/brigalow \
     -n brigalow \
     -f deploy/azure/aks/values-aks.yaml \
     --set image=myacr.azurecr.io/brigalow-hsm@sha256:<64-hex> \
     --set existingSecret=brigalow-runtime-secret
   ```
4. Front the `app-routing-system` NGINX controller with Application Gateway (WAF v2) enforcing TLS 1.2/1.3, 64 KiB body limit, zero upstream retries, and disabled query-string logging.

## 6. On-premises deployment: RHEL 9 containers (Podman Quadlet)

RHEL 9 with **Podman 4.4+ Quadlet** runs Brigalow as hardened systemd services without a Docker daemon, with SELinux `Enforcing`, `firewalld`, and direct vendor PKCS#11 HSM access.

::: landscape
![Brigalow on-premises RHEL 9 Podman Quadlet deployment architecture showing Corporate/Build VLAN, hardened RHEL 9 signing host with firewalld, Quadlet network, nginx-unprivileged proxy, brigalow-server UBI 9 HSM container, tmpfs secrets, offline admin host, and segmented PostgreSQL, HSM, TSA, and audit VLANs.](../diagrams/drawio/export/04-onprem-rhel-podman-architecture.png)
:::

### 6.1 Prepare the RHEL 9 host

```bash
# Confirm SELinux is Enforcing and Podman 4.4+ is installed
getenforce
podman --version

# Create tmpfs-backed private directories with exact container UID ownership
sudo install -d -m 0700 -o 10001 -g 10001 /run/brigalow/config
sudo install -d -m 0700 -o 101 -g 101 /run/brigalow/tls
sudo install -d -m 0755 /etc/brigalow
sudo install -m 0644 deploy/production/nginx.conf /etc/brigalow/nginx.conf
```

Populate `/run/brigalow/config` (`0600`, UID `10001`) from your secret manager (HashiCorp Vault Agent, CyberArk Conjur, or systemd `LoadCredential=`): `config.toml`, `identity.json`, `db-ca.pem`, `db-password`, `hsm-pin`, `login-key`, and pinned DER trust anchors. Populate `/run/brigalow/tls` (`0600`, UID `101`) with `tls.crt` and `tls.key`.

### 6.2 Configure firewalld and run offline database migrations

```bash
# Restrict inbound TCP 8443 strictly to approved CI runner and staff CIDRs
sudo firewall-cmd --permanent --new-zone=brigalow-ingress
sudo firewall-cmd --permanent --zone=brigalow-ingress --add-source=10.20.0.0/24
sudo firewall-cmd --permanent --zone=brigalow-ingress --add-port=8443/tcp
sudo firewall-cmd --reload
```

From a **separate operator admin host** (never placing `brigalow_owner` on `/run/brigalow/config`), execute `brigalow-admin migrate`, create `brigalow_runtime` in PostgreSQL, and run `brigalow-admin org-create --org <ORG_UUID> --name "<Name>"` using `podman run --rm --read-only --user 10001:10001 --cap-drop=ALL --entrypoint /usr/local/bin/brigalow-admin`.

### 6.3 Install Quadlet units, run preflight, and start

```bash
sudo install -m 0644 deploy/on-prem/rhel-podman/quadlet/brigalow-control-plane.network /etc/containers/systemd/
sudo install -m 0644 deploy/on-prem/rhel-podman/quadlet/brigalow-server.container /etc/containers/systemd/
sudo install -m 0644 deploy/on-prem/rhel-podman/quadlet/brigalow-proxy.container /etc/containers/systemd/

# Set Image= in brigalow-server.container to your immutable @sha256: digest,
# and set PublishPort= in brigalow-proxy.container to your chosen bind IP.

sudo python3 deploy/on-prem/rhel-podman/brigalow-preflight.py \
  --quadlet-dir /etc/containers/systemd \
  --config-dir /run/brigalow/config \
  --tls-dir /run/brigalow/tls

sudo systemctl daemon-reload
sudo systemctl enable --now brigalow-server.service brigalow-proxy.service
```

## 7. On-premises deployment: VMware vSphere with Tanzu (TKG / TKGs)

VMware Tanzu deployments layer `deploy/on-prem/vmware-tanzu/` onto Brigalow's single-replica Helm chart (`deploy/helm/brigalow`), integrating with **Antrea CNI**, **Contour / Envoy**, **NSX ALB (Avi)**, and **Harbor**.

::: landscape
![Brigalow on-premises VMware vSphere with Tanzu (TKG / TKGs) deployment architecture showing NSX ALB (Avi), Contour HTTPProxy, restricted-PSA brigalow namespace, Antrea default-deny NetworkPolicy, single-replica Helm pod with memory-backed secret init container, Harbor registry, one-shot migration Job, and dedicated PostgreSQL, Network HSM, TSA, audit, and SIEM VLANs.](../diagrams/drawio/export/05-onprem-vmware-tanzu-architecture.png)
:::

### 7.1 Namespace, migration Job, and runtime Secret

```bash
# 1. Create PSA-restricted namespace
kubectl apply -f deploy/on-prem/vmware-tanzu/namespace-psa.yaml

# 2. Create short-lived owner Secret and run one-shot migration Job (server scaled to 0)
kubectl -n brigalow create secret generic brigalow-owner-migrate-secret \
  --from-file=admin.toml=/secure/admin.toml \
  --from-file=owner-password=/secure/pg-owner-password \
  --from-file=db-ca.pem=/secure/db-ca.pem

# Edit migrate-job.yaml to set your Harbor @sha256: digest, then run and clean up:
kubectl apply -f deploy/on-prem/vmware-tanzu/migrate-job.yaml
kubectl -n brigalow wait --for=condition=complete job/brigalow-admin-migrate --timeout=120s
kubectl -n brigalow delete job/brigalow-admin-migrate secret/brigalow-owner-migrate-secret

# 3. Create runtime-only Secret (never include brigalow_owner credentials)
kubectl -n brigalow create secret generic brigalow-runtime-secret \
  --from-file=config.toml=/secure/runtime/config.toml \
  --from-file=identity.json=/secure/runtime/identity.json \
  --from-file=db-ca.pem=/secure/runtime/db-ca.pem \
  --from-file=db-password=/secure/runtime/db-password \
  --from-file=hsm-pin=/secure/runtime/hsm-pin \
  --from-file=login-key=/secure/runtime/login-key \
  --from-file=corp-root.der=/secure/runtime/corp-root.der
```

### 7.2 Helm install and Contour `HTTPProxy`

Edit `deploy/on-prem/vmware-tanzu/values-tanzu.yaml` to replace the documentation CIDRs with your actual PostgreSQL (`5432`), Network HSM (`1792`/`9004`/`3001`), and corporate OIDC/TSA/gate (`443`) VLAN CIDRs, then install:

```bash
helm upgrade --install brigalow deploy/helm/brigalow \
  -n brigalow \
  -f deploy/on-prem/vmware-tanzu/values-tanzu.yaml \
  --set image=harbor.corp.internal/platform/brigalow-hsm@sha256:<64-hex> \
  --set existingSecret=brigalow-runtime-secret

# Update fqdn and TLS secretName in contour-httpproxy.yaml, then apply:
kubectl apply -f deploy/on-prem/vmware-tanzu/contour-httpproxy.yaml
```

Verify that Contour's global configuration (or NSX ALB / Avi WAF policy) enforces the 64 KiB body limit and omits query strings from access logs so OIDC authorisation codes are never recorded.

## 8. On-premises deployment: Hardened Linux Docker Compose

For standard Linux hosts running Docker Engine, always invoke `deploy/production/compose.yml` through `scripts/production.py` (direct `docker compose` bypasses image-digest, ownership, and `0700`/`0600` file-mode guards):

```bash
export BRIGALOW_IMAGE="registry.internal/brigalow-hsm@sha256:<64-hex>"
export BRIGALOW_CONFIG_DIR="/run/brigalow/config"
export BRIGALOW_TLS_DIR="/run/brigalow/tls"

python3 scripts/production.py --context default config --quiet
python3 scripts/production.py --context default up -d
```

## 9. Post-deployment verification checklist

Execute every check below from an operator workstation before enabling production signing:

| # | Check | Command / action | Expected result |
|---|---|---|---|
| 1 | **TLS certificate & protocol** | `openssl s_client -connect <host>:443 -servername <host> -tls1_2 </dev/null` | Valid corporate/public chain matching `<host>`, TLS 1.2/1.3 only, HSTS header present |
| 2 | **Health & readiness** | `curl --fail-with-body -sS https://<host>/healthz` | HTTP `200`, `{"status":"ok","mode":"production","signing_available":true}` |
| 3 | **Absent debug & error redaction** | `curl -sS -o /dev/null -w '%{http_code}\n' https://<host>/debug` | HTTP `404`; container logs contain zero PINs, passwords, or login keys |
| 4 | **Human OIDC + separation** | Sign in as `org_admin` and `key_custodian` separately | `org_admin` sees project creation; `key_custodian` cannot submit or approve |
| 5 | **Test-purpose digest sign** | `brig sign --server https://<host> --org <org> --project <proj> --policy test --format cms --output test.cms sample.bin` | Returns detached CMS; `openssl cms -verify -binary -inform DER -in test.cms -content sample.bin -CAfile <root.pem> -purpose any` succeeds |
| 6 | **Audit chain verification** | Export JSONL and run `brig audit verify export.jsonl` (with `--checkpoint` + `--public-key` + `--expected-head` on HSM deployments) | Passes with exact head match; tamper of 1 byte fails naming exact `seq` |
| 7 | **CNI / Firewall negative test** | Attempt TCP connection to `:8080` or `:5432` from an unapproved pod/host | Connection refused / timed out (NetworkPolicy / NSG / firewalld enforced) |

## 10. Upgrades, schema cutovers, and rollback rules

### 10.1 Routine single-instance upgrades

1. Take an encrypted PostgreSQL backup and (on HSM deployments) publish and verify a fresh signed audit checkpoint (`brigalow-audit checkpoint` + `brig audit verify --expected-head`).
2. Stop the single `brigalow-server` instance (scale Deployment to `0` on Tanzu/AKS, or `systemctl stop brigalow-server` on RHEL 9).
3. Run `brigalow-admin migrate` from the offline admin host or one-shot `migrate-job.yaml` using `brigalow_owner`. Confirm `Operator operation completed`.
4. Update the immutable `@sha256:` image digest (never a mutable tag) in your Quadlet unit, Helm values, or Bicep parameters (remembering Azure VM `customData` rules if boot scripts changed).
5. Start the single server instance and rerun the verification checklist (Section 9).

### 10.2 Rollback rules

**Never run an older `brigalow-server` binary against a newer database schema.** The server checks exact migration versions and checksums at startup and fails closed. If a release must be rolled back after schema migrations have been applied, execute the full disaster-recovery restore procedure (SOP 11) from the pre-upgrade database backup and reconcile audit checkpoints, CRLs, and release-window consumption before re-enabling signing.

## 11. Complete configuration and environment variable reference

| Setting / env var | Required | Description |
|---|---|---|
| `BRIGALOW_MODE` / `mode` | Yes | `"production"` (default; refuses `software` and `csc_mock`) or `"lab"` (dev only; refuses `release`) |
| `BRIGALOW_BIND` / `bind` | Yes | Internal HTTP listener (`0.0.0.0:8080` inside container; never exposed publicly) |
| `BRIGALOW_CONFIG` | Yes | Path to `config.toml` (`/run/brigalow/config.toml`) |
| `BRIGALOW_IDENTITY_FILE` | Yes | Path to `identity.json` (`/run/brigalow/identity.json`) |
| `backend` | Yes | `"pkcs11"` (on-prem / AKS HSM), `"artifact_signing"` (Azure VM), or `"disabled"` (`brigalow-admin`/`recover` only) |
| `backend_id` | Yes | Stable operator-chosen identifier preserved across backups/restores |
| `hsm_module`, `hsm_token`, `hsm_pin_file` | PKCS#11 | Exact path to vendor `.so`, token label, and `0600` PIN file |
| `db_host`, `db_port`, `db_name`, `db_user` | Yes | PostgreSQL connection details (`db_user = "brigalow_runtime"`) |
| `db_ca_file`, `db_password_file` | Yes | CA PEM for `sslmode=verify-full` and `0600` password file |
| `[login_keys]` (`active`, `previous`) | Human OIDC | Dedicated 32-byte base64 key files (`0600`, max 4 previous entries, IDs `1–32` chars `[A-Za-z0-9_-]`) |
| `[rate_limit]` (`requests`, `period_seconds`) | Optional | DB-shared credential/workload budget (max `100000` / `3600`) |
| `[[trust_anchors]]` (`name`, `tier`, `file`) | Production | Pinned DER root CA files (`tier = "private"` or `"external-ca"`) |
| `[tsa]` (`url`, `signer_file`, `anchors`) | Optional | Verified HTTPS RFC 3161 TSA (HTTP refused) |
| `[artifact_signing]` (`endpoint`, `managed_identity_client_id`, `bindings`) | Azure | `https://<region>.codesigning.azure.net`, MI client ID, profile bindings + pinned EKUs |

## 12. Troubleshooting

| Symptom | Likely root cause | Resolution |
|---|---|---|
| `database startup failed` on first boot | `brigalow_runtime` role missing, wrong password (check trailing newline), unsafe privileges (`BYPASSRLS`/owner), missing migration, or TLS `verify-full` hostname mismatch | Complete owner bootstrap (`brigalow-admin migrate` + `CREATE ROLE brigalow_runtime ... IN ROLE brigalow_app`) and confirm DNS resolves DB FQDN privately |
| `cannot materialise configuration from Key Vault` (Azure) | RBAC role propagation (up to 10 min), broken `privatelink.vaultcore.azure.net` resolution, non-digest image, or malformed 32-byte login key | Check `getent hosts <kv>.vault.azure.net` returns `10.40.2.x`, verify 2 MI roles, then `systemctl restart brigalow.service` |
| Helm template fails with `only one replica is supported` | `replicas` overridden to `> 1` | Keep `replicas: 1`; multi-replica signing is unsupported (`AT-HA-02`) |
| Tanzu / AKS ingress returns `502` or times out | Antrea/Cilium `NetworkPolicy` ingress namespace or pod label mismatch | Confirm `ingressPodLabels` clears default `ingress-nginx` keys (`null`) and matches live Envoy/NGINX pod labels |
| `brigalow-preflight.py` exits with code 2 | Mutable tag, symlink, permissive file mode (not `0600`/`0700`), wrong UID owner, SoftHSM path, or inline secret in TOML | Fix ownership (`10001` / `101`), `chmod 0700`/`0600`, pin `@sha256:` digest, and move secret to `*_file` |
| Azure Artifact Signing returns `403` | `signingEndpoint` region code does not match account region, or MI lacks `Artifact Signing Certificate Profile Signer` on the profile | Align `signingEndpoint` with account region and verify MI role scope |
| Signing request stuck in `signing` after crash | Host rebooted or HSM hung mid-call | Do **not** blindly retry. Inspect via `GET /v1/orgs/{org}/requests/{id}/inspection` (SOP 9) and reconcile with HSM/Azure logs |
