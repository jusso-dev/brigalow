#!/usr/bin/env bash
# Rebuilds every Brigalow diagram (draw.io -> SVG + 2x PNG), branded PDF, editable Word DOCX,
# and verified figure artefact pack in one deterministic run.
set -euo pipefail
repo="$(cd "$(dirname "$0")/../.." && pwd)"

echo "==> 1/4 Exporting draw.io architecture diagrams (real Azure & on-prem icons)..."
"$repo/docs/diagrams/drawio/export.sh"

echo "==> 2/4 Building Brigalow Solution Design Document (PDF + DOCX)..."
BRIGALOW_SKIP_PACK=1 "$repo/tools/docs/build-doc.sh" "$repo/docs/design" Brigalow-Solution-Design-Document

echo "==> 3/4 Building Deployment Guide, Administrator SOPs, and Developer Guide (PDF + DOCX)..."
python3 "$repo/tools/docs/build-admin-docs.py" --skip-pack

echo "==> 4/4 Building and verifying numbered figure artefact pack..."
python3 "$repo/tools/docs/build-artefact-pack.py"
echo "Done."
