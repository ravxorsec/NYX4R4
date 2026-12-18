#!/usr/bin/env bash
# Build an offline installation bundle for air-gapped Linux servers.
# Usage: bash deploy/make_offline_bundle.sh [output-dir]
set -euo pipefail
OUT="${1:-dist/nyx4r4-offline-$(date +%Y%m%d)}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PY="${PYTHON:-python3}"

mkdir -p "$OUT/wheels"
"$PY" -m pip download --quiet -r "$ROOT/requirements.txt" -d "$OUT/wheels"
cp -r "$ROOT/backend" "$ROOT/frontend" "$ROOT/agent" "$ROOT/detections" "$ROOT/playbooks" \
      "$ROOT/deploy" "$ROOT/docs" "$ROOT/tools" "$ROOT/install.sh" "$ROOT/uninstall.sh" "$ROOT/requirements.txt" \
      "$ROOT/Makefile" "$ROOT/README.md" "$ROOT/LICENSE" "$OUT/"
( cd "$OUT" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS )
tar -czf "${OUT}.tar.gz" -C "$(dirname "$OUT")" "$(basename "$OUT")"
echo "Offline bundle: ${OUT}.tar.gz"
echo "On the target host: tar xzf $(basename "${OUT}.tar.gz") && sudo ./${OUT}/install.sh --offline $(basename "$OUT")"
echo "Verify integrity first with: sha256sum -c SHA256SUMS"
