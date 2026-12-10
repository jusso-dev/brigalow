# Azure Kubernetes Service (AKS) enterprise pattern (PKCS#11 HSM)

While [`deploy/azure/main.bicep`](../main.bicep) is the primary Azure reference for **Azure Artifact Signing** (single Trusted Launch VM with IMDS managed identity), regulated Azure customers with an **Azure Dedicated HSM** or an **ExpressRoute-connected on-premises HSM** can host Brigalow on a private **Azure Kubernetes Service (AKS)** cluster using the repository's single-replica Helm chart ([`deploy/helm/brigalow`](../../helm/brigalow)) and [`values-aks.yaml`](values-aks.yaml).

> **Status:** Reference Helm overlay validated offline (`python3 deploy/on-prem/test_on_prem.py`). Not live-deployed to AKS. `replicas: 1` and `strategy.type: Recreate` remain mandatory.

## Key requirements on AKS

1. **Private AKS cluster** with **Azure CNI Powered by Cilium** (or Calico/Azure NPM) so `NetworkPolicy` is enforced.
2. **Private Azure Container Registry (ACR)** attached via `AcrPull` managed identity, holding your reviewed, vulnerability-scanned, digest-pinned HSM image (`@sha256:...`).
3. **Secrets from Azure Key Vault** synced into the runtime Kubernetes Secret via Secrets Store CSI Driver or an operator secret controller (never include `brigalow_owner` credentials in the runtime Secret).
4. **TLS Ingress hardening:** Configure AKS Application Routing (NGINX) or **Application Gateway for Containers (WAF v2)** with TLS 1.2/1.3, 64 KiB max request body, `proxy-next-upstream: "off"`, and disabled query-string logging (to prevent OIDC authorisation code leakage).
5. **Separate one-shot migrations:** Run `brigalow-admin migrate` using the isolated Job pattern in [`deploy/on-prem/vmware-tanzu/migrate-job.yaml`](../../on-prem/vmware-tanzu/migrate-job.yaml) while the `brigalow` Deployment is scaled to `0`.
6. **Observability:** Route AKS platform diagnostics, Key Vault audit logs, and PostgreSQL logs to **Azure Monitor / Log Analytics / Microsoft Sentinel**; retain `brigalow-audit` checkpoints off-host in an immutable storage account with WORM policy.
