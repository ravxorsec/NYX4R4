#!/usr/bin/env bash
# Build an offline installation bundle for air-gapped Linux servers.
# Usage: bash deploy/make_offline_bundle.sh [output-dir]
set -euo pipefail
OUT="${1:-dist/nyx4r4-offline-$(date +%Y%m%d)}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PY="${PYTHON:-python3}"

if [ -e "$OUT" ] || [ -e "${OUT}.tar.gz" ]; then
  echo "Choose a new output path to avoid mixing releases." >&2
  exit 1
fi
mkdir -p "$OUT/wheels"
"$PY" -m pip download --only-binary=:all: --quiet -r "$ROOT/requirements.txt" -d "$OUT/wheels"
tar -C "$ROOT" --exclude='__pycache__' --exclude='*.pyc' --exclude='.env' --exclude='*.db' \
  -cf - backend frontend agent detections playbooks deploy docs tools install.sh uninstall.sh requirements.txt Makefile README.md LICENSE NOTICE |
  tar -C "$OUT" -xf -
( cd "$OUT" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS )
tar -czf "${OUT}.tar.gz" -C "$(dirname "$OUT")" "$(basename "$OUT")"
echo "Offline bundle: ${OUT}.tar.gz"
echo "On the target host: tar xzf $(basename "${OUT}.tar.gz") && cd $(basename "$OUT") && sha256sum -c SHA256SUMS && sudo ./install.sh --offline ."
echo "Verify integrity first with: sha256sum -c SHA256SUMS"
