#!/usr/bin/env bash
# Install RAVXOR NYX4R4 from the official GitHub repository.
# Usage: bash deploy/install-from-github.sh [install.sh options]
set -euo pipefail

REPO_URL="${NYX4R4_REPO_URL:-https://github.com/ravxorsec/NYX4R4.git}"
DEST="${NYX4R4_SRC_DIR:-/opt/nyx4r4/src}"

say() { printf '[nyx4r4] %s\n' "$*"; }
fail() { printf '[nyx4r4] error: %s\n' "$*" >&2; exit 1; }

command -v git >/dev/null 2>&1 || fail "git is required to clone from GitHub. Install git and run again."
if [ -d "$DEST/.git" ]; then
  say "Updating existing checkout in $DEST ..."
  git -C "$DEST" fetch --depth 1 origin main
  git -C "$DEST" checkout -B main FETCH_HEAD
else
  say "Cloning $REPO_URL into $DEST ..."
  mkdir -p "$(dirname "$DEST")"
  git clone --depth 1 "$REPO_URL" "$DEST"
fi

if [ ! -f "$DEST/install.sh" ]; then
  fail "install.sh was not found in the downloaded source"
fi
say "Starting the installer. Pass --check first to preview the plan."
exec bash "$DEST/install.sh" "$@"
