#!/usr/bin/env bash
# RAVXOR NYXARA uninstaller. Preserves data unless --purge is passed.
# Handles systemd, OpenRC, runit, SysV init, and cron backup entries.
set -euo pipefail
echo "NYXARA by Eftekhar Alam Pranto | [1/2] Checking removal settings"
PURGE=0
[ "${1:-}" = "--purge" ] && PURGE=1
DATA_DIR="${NYX4R4_DATA:-/var/lib/nyx4r4}"

if [ "$(id -u)" != 0 ]; then echo "Run as root" >&2; exit 1; fi

if [ "$PURGE" = 1 ]; then
  if [ "$DATA_DIR" != /var/lib/nyx4r4 ] || [ -L "$DATA_DIR" ] || [ ! -f "$DATA_DIR/nyx4r4.db" ]; then
    echo "FAIL  Refusing to purge an unverified directory. Retain custom data for manual review." >&2
    exit 1
  fi
fi
echo "[2/2] Removing service files"
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl disable --now nyx4r4-backup.timer 2>/dev/null || true
  systemctl disable --now nyx4r4 2>/dev/null || true
  rm -f /etc/systemd/system/nyx4r4.service /etc/systemd/system/nyx4r4-backup.service /etc/systemd/system/nyx4r4-backup.timer
  systemctl daemon-reload || true
fi
if command -v rc-service >/dev/null 2>&1; then
  rc-service nyx4r4 stop 2>/dev/null || true
  rc-update del nyx4r4 default 2>/dev/null || true
  rm -f /etc/init.d/nyx4r4
fi
if command -v sv >/dev/null 2>&1 && [ -d /etc/sv/nyx4r4 ]; then
  sv stop nyx4r4 2>/dev/null || true
  rm -f /etc/service/nyx4r4 /var/service/nyx4r4 /service/nyx4r4
  rm -rf /etc/sv/nyx4r4
fi
if [ -f /etc/init.d/nyx4r4 ]; then
  if command -v service >/dev/null 2>&1; then service nyx4r4 stop 2>/dev/null || true; fi
  if command -v update-rc.d >/dev/null 2>&1; then update-rc.d -f nyx4r4 remove >/dev/null 2>&1 || true; fi
  rm -f /etc/init.d/nyx4r4
fi
rm -f /etc/cron.d/nyx4r4-backup
rm -rf /opt/nyx4r4
rm -f /etc/nyx4r4.env

if [ "$PURGE" = 1 ]; then
  echo "Purging ${DATA_DIR} (events, cases, evidence, backups)…"
  rm -rf "$DATA_DIR"
  if command -v userdel >/dev/null 2>&1; then userdel nyx4r4 2>/dev/null || true
  elif command -v deluser >/dev/null 2>&1; then deluser nyx4r4 2>/dev/null || true; fi
  echo "Purged."
else
  echo "Application removed. Data preserved in ${DATA_DIR}."
  echo "Backups, evidence, and audit records stay in place. Run with --purge to delete them."
fi
