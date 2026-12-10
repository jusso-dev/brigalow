Official architecture icons referenced by Brigalow diagrams:

- **Microsoft Azure icons**: referenced via draw.io's built-in `img/lib/azure2/` official Microsoft Azure Architecture Icon library (used under Microsoft's architecture icon terms: "Microsoft permits the use of these icons in architectural diagrams, training materials, or documentation"; product names appear beside every icon; icons are not cropped, recoloured, or distorted).
- **Container / Platform icons**: draw.io's built-in `img/lib/mscae/` (Docker, Kubernetes, OpenShift) and `img/lib/azure2/` (Azure Red Hat OpenShift, Azure VMware Solution, Dedicated HSM, Container Registries, Kubernetes Services, Key Vaults, PostgreSQL, Virtual Networks, NSGs, Private Endpoints, Managed Identities, Entra ID, Sentinel, Monitor, Recovery Services Vaults) plus `images/github-logo.svg`.
- **Brigalow brand mark**: `docs/design/brigalow-mark.svg` (repository-owned, derived from `crates/brigalow-server/templates/base.html` and `docs/assets/brigalow-banner.png`).

Regenerate all editable `.drawio`, vector `.svg`, and 2x `.png` diagrams with:

```bash
docs/diagrams/drawio/export.sh
```
