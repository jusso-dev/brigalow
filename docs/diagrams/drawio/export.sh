#!/usr/bin/env bash
# Regenerates brigalow-design.drawio from build_drawio.py, then exports every page to SVG and PNG (2x)
# with the draw.io desktop CLI. Run from anywhere:  docs/diagrams/drawio/export.sh
#
# Needs: python3 and draw.io desktop (macOS: brew install --cask drawio;
# Linux: drawio .deb/.rpm/AppImage under xvfb-run when headless).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
src="$here/brigalow-design.drawio"
out="$here/export"

drawio_bin="${DRAWIO:-}"
if [[ -z "$drawio_bin" ]]; then
  for c in drawio /Applications/draw.io.app/Contents/MacOS/draw.io /opt/drawio/drawio; do
    if command -v "$c" >/dev/null 2>&1; then drawio_bin="$c"; break; fi
  done
fi
[[ -n "$drawio_bin" ]] || { echo "draw.io desktop not found. Install it or set DRAWIO=/path/to/drawio." >&2; exit 1; }

python3 "$here/build_drawio.py"
mkdir -p "$out"

names=(
  01-logical-architecture
  02-azure-deployment-architecture
  03-azure-enterprise-aks-hsm
  04-onprem-rhel-podman-architecture
  05-onprem-vmware-tanzu-architecture
  06-signing-request-lifecycle
  07-identity-rbac-trust-boundaries
  08-audit-checkpoints-dr-topology
)

for i in "${!names[@]}"; do
  page=$((i + 1))
  name="${names[$i]}"
  "$drawio_bin" --export --format svg --page-index "$page" --embed-svg-images --embed-svg-fonts false --output "$out/$name.svg" "$src" 2>/dev/null
  "$drawio_bin" --export --format png --page-index "$page" --scale 2 --border 16 --output "$out/$name.png" "$src" 2>/dev/null
  echo "exported page $page: $name"
done
