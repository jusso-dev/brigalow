# On-premises hosting references

Brigalow is designed to run completely self-hosted — including air-gapped networks — with private keys confined to an operator-owned **PKCS#11 HSM** and every policy decision written to a tamper-evident PostgreSQL audit chain.

| Hosting model | Location | Target platform | Key custody |
| --- | --- | --- | --- |
| **RHEL 9 Containers (Podman Quadlet)** | [`rhel-podman/`](rhel-podman/README.md) | Red Hat Enterprise Linux 9, SELinux Enforcing, systemd Quadlet, firewalld | Vendor PKCS#11 HSM (Network HSM or YubiHSM2) |
| **VMware vSphere with Tanzu (TKG / TKGs)** | [`vmware-tanzu/`](vmware-tanzu/README.md) | Tanzu Kubernetes Grid, Antrea CNI, Contour `HTTPProxy`, NSX ALB, Harbor | Vendor PKCS#11 Network HSM over dedicated VLAN |
| **Hardened Docker Compose** | [`../production/`](../production/README.md) | Linux Docker Engine + `scripts/production.py` + `nginx-unprivileged` | Vendor PKCS#11 HSM |
| **Generic Kubernetes (Helm)** | [`../helm/brigalow/`](../helm/brigalow/) | Any CNCF Kubernetes with NetworkPolicy-enforcing CNI | Vendor PKCS#11 HSM |

## Shared security invariants across all on-premises models

- **Single instance only:** `replicas: 1` with `Recreate` rollout strategy until multi-process signing fencing (`AT-HA-02`) is implemented and qualified.
- **Immutable digest pinning:** Every container image reference must use `@sha256:<64 hex>`.
- **Non-root, read-only, dropped capabilities:** `brigalow-server` runs as UID/GID `10001` with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges`, and `0700`/`0600` tmpfs secret mounts.
- **Separated database roles:** `brigalow_owner` runs offline via `brigalow-admin` only; `brigalow_runtime` (`brigalow_app`) has no schema ownership, no `BYPASSRLS`, and insert-only grants on `audit_entries`.
- **No software fallback:** `mode = "production"` refuses the lab software backend at startup.
- **Optional Private CA isolation:** `brigalow-ca` runs out-of-band with a separate HSM partition and separate `brigalow_ca` database login.

## Offline validation

Run the automated offline guard suite (requires Python 3 and Helm 3/4; contacts no cluster or HSM):

```bash
python3 deploy/on-prem/test_on_prem.py
```

For full architecture diagrams and step-by-step operator procedures, see the [Deployment Guide](../../docs/admin/deployment-guide.md) and [Administrator SOPs](../../docs/admin/admin-sops.md) (also published as branded PDF and Word editions in [`docs/`](../../docs/)).
