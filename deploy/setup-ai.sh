#!/usr/bin/env bash
# Optional helper: install a free local AI runtime (Ollama) and pull a small model.
# NYX4R4 works without any model. This script is opt-in and makes outbound network
# calls to install Ollama and download the model. Run it only if you want local AI.
#
# Usage: ./deploy/setup-ai.sh [model]
# Default model: qwen2.5:3b-instruct (small, CPU-friendly; slow on CPU only).
set -euo pipefail
MODEL="${1:-qwen2.5:3b-instruct}"

say() { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mWARN:\033[0m %s\n' "$*"; }

if ! command -v ollama >/dev/null 2>&1; then
  say "Ollama is not installed."
  echo "Install it with one of these:"
  echo "  curl -fsSL https://ollama.com/install.sh | sh     # official installer (needs network)"
  echo "  or your distribution package, e.g. pacman -S ollama"
  echo "Then run this script again."
  exit 1
fi

say "Ollama binary: $(command -v ollama)"
if curl -fsS -m 3 http://127.0.0.1:11434/api/tags >/dev/null 2>&1; then
  say "Ollama API is reachable on 127.0.0.1:11434."
else
  warn "Ollama API is not reachable on 127.0.0.1:11434."
  if command -v systemctl >/dev/null 2>&1; then
    echo "Start it with: sudo systemctl enable --now ollama"
  else
    echo "Start it with: ollama serve &"
  fi
  exit 1
fi

say "Pulling model '${MODEL}'. This downloads several GB and can take a while."
ollama pull "${MODEL}"

say "Done. Installed models:"
curl -fsS http://127.0.0.1:11434/api/tags | python3 -c 'import json,sys; d=json.load(sys.stdin); [print(" -", m["name"]) for m in d.get("models", [])]' || true

cat <<EOF

Next steps in the NYX4R4 console:
  1. Open AI & MCP (or Settings) and enter model: ${MODEL}
  2. Click "Save model" and then "Test connection".
  3. Use "Explain with AI" on any alert, or "Ask NYX4R4".

Server-wide defaults can also be set in /etc/nyx4r4.env:
  NYX4R4_OLLAMA_URL=http://127.0.0.1:11434
  NYX4R4_LLM_MODEL=${MODEL}
Restart the service after editing that file.

Notes:
  - The model is optional and free. Core detection, risk, SOAR, and audit do not use it.
  - CPU-only machines are slow (30-120 seconds per answer for a 3B model). A GPU is faster.
  - AI output is a suggestion. It cannot execute actions. High-impact steps still need human approval.
EOF
