# On-premises reference: VMware vSphere with Tanzu (TKG / TKGs)

This directory adapts Brigalow's single-instance Helm chart ([`deploy/helm/brigalow`](../../helm/brigalow)) for **VMware Tanzu Kubernetes Grid (TKG)** and **vSphere with Tanzu (TKGs)** clusters running **Antrea CNI**, **Contour / Envoy** ingress, **NSX-T / Avi Load Balancer (NSX ALB)**, and **Harbor** private container registry.

> **Status:** Reference configuration validated offline (`helm template` + `python3 deploy/on-prem/test_on_prem.py`). No live Tanzu cluster or vendor HSM has been qualified by this repository. `replicas: 1` and `strategy.type: Recreate` remain strictly enforced by the Helm chart.

## Components in this directory

| File | Purpose |
| --- | --- |
| [`namespace-psa.yaml`](namespace-psa.yaml) | Creates the `brigalow` namespace with Pod Security Admission `restricted` enforcement |
| [`values-tanzu.yaml`](values-tanzu.yaml) | Helm overlay for Contour (`tanzu-system-ingress` / `app: envoy`) and explicit Antrea `NetworkPolicy` egress |
| [`contour-httpproxy.yaml`](contour-httpproxy.yaml) | Contour `HTTPProxy` with TLS 1.2+, HSTS, strict timeouts, header stripping, and `retryPolicy.count: 0` |
| [`migrate-job.yaml`](migrate-job.yaml) | One-shot `brigalow-admin migrate` Kubernetes Job using a separate, short-lived owner Secret |

## Deployment sequence

1. **Mirror and pin the HSM-enabled image in Harbor** with vulnerability scanning enabled, and capture its immutable `@sha256:` digest.
2. **Create the restricted namespace:**
   ```bash
   kubectl apply -f deploy/on-prem/vmware-tanzu/namespace-psa.yaml
   ```
3. **Create the short-lived owner Secret and run migrations** while no server pod is running (delete the Secret immediately afterward):
   ```bash
   kubectl -n brigalow create secret generic brigalow-owner-migrate-secret \
     --from-file=admin.toml=/secure/admin.toml \
     --from-file=owner-password=/secure/pg-owner-password \
     --from-file=db-ca.pem=/secure/db-ca.pem
   # Set the immutable @sha256: digest in migrate-job.yaml, then:
   kubectl apply -f deploy/on-prem/vmware-tanzu/migrate-job.yaml
   kubectl -n brigalow wait --for=condition=complete job/brigalow-admin-migrate --timeout=120s
   kubectl -n brigalow delete job/brigalow-admin-migrate secret/brigalow-owner-migrate-secret
   ```
4. **Provision the runtime Secret** (`brigalow-runtime-secret`) containing only `config.toml`, `identity.json`, `db-ca.pem`, `db-password` (`brigalow_runtime`), `hsm-pin`, `login-key`, and trust anchors (never `brigalow_owner`), plus the Contour TLS Secret (`brigalow-ingress-tls`) via cert-manager or your corporate PKI.
5. **Install the single-replica Helm release** (replace the example CIDRs in `values-tanzu.yaml` with your Postgres, HSM, IdP, and TSA VLANs first):
   ```bash
   helm upgrade --install brigalow deploy/helm/brigalow \
     -n brigalow \
     -f deploy/on-prem/vmware-tanzu/values-tanzu.yaml \
     --set image=harbor.corp.internal/platform/brigalow-hsm@sha256:<64-hex> \
     --set existingSecret=brigalow-runtime-secret
   ```
6. **Expose over Contour `HTTPProxy`** (adjust `fqdn` to match `public_url` in `identity.json` and your NSX ALB / Avi VIP):
   ```bash
   kubectl apply -f deploy/on-prem/vmware-tanzu/contour-httpproxy.yaml
   ```
7. **Verify Antrea CNI NetworkPolicy enforcement and `/healthz`** before onboarding signing policies.
