#!/usr/bin/env bash
# RAVXOR NYXARA installer v1.2.0 (single node, Linux).
# Supports: Debian/Ubuntu (apt), Fedora/RHEL/Rocky/Alma (dnf/yum), Arch (pacman),
# openSUSE/SLES (zypper), Alpine (apk). Init: systemd, OpenRC, runit, SysV.
# Usage: sudo ./install.sh [--port 9999] [--profile minimal|standard|performance]
#        [--offline <bundle-dir>] [--no-tls] [--skip-deps] [--mcp] [--check]
#        [--no-ai] [--loopback|--lan] [--update]
# Default: listens on 127.0.0.1 and uses an existing local Ollama service if available.
# Use --lan for remote agents over TLS and --no-ai to skip the local AI runtime.
set -euo pipefail

PORT="${NYX4R4_PORT:-9999}"
PROFILE=""
OFFLINE_DIR=""
NO_TLS=0
CHECK_ONLY=0
SKIP_DEPS=0
WITH_MCP=0
NO_AI=0
LOOPBACK=1
UPDATE_ONLY=0
AI_MODEL="${NYX4R4_LLM_MODEL:-qwen2.5:3b-instruct}"
DATA_DIR="${NYX4R4_DATA:-/var/lib/nyx4r4}"
SERVICE_USER="nyx4r4"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_DIR="/opt/nyx4r4/app"
VENV_DIR="/opt/nyx4r4/venv"
ENV_FILE="/etc/nyx4r4.env"

say()  { printf '\033[1;36m[nyx4r4]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[nyx4r4]\033[0m %s\n' "$*" >&2; }
fail() { printf '\033[1;31m[nyx4r4]\033[0m %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --port) [ "$#" -ge 2 ] || fail "--port needs a value"; PORT="$2"; shift 2 ;;
    --profile) [ "$#" -ge 2 ] || fail "--profile needs a value"; PROFILE="$2"; shift 2 ;;
    --offline) OFFLINE_DIR="${2:-}"; [ -n "$OFFLINE_DIR" ] || fail "--offline needs a bundle directory"; shift 2 ;;
    --no-tls) NO_TLS=1; shift ;;
    --skip-deps) SKIP_DEPS=1; shift ;;
    --mcp) WITH_MCP=1; shift ;;
    --no-ai) NO_AI=1; shift ;;
    --lan) LOOPBACK=0; shift ;;
    --loopback) LOOPBACK=1; shift ;;
    --update) UPDATE_ONLY=1; shift ;;
    --check) CHECK_ONLY=1; shift ;;
    -h|--help) sed -n '2,9p' "$0"; exit 0 ;;
    *) fail "unknown option: $1 (try --help)" ;;
  esac
done

if [ "$UPDATE_ONLY" = 1 ]; then
  command -v python3 >/dev/null 2>&1 || fail "python3 is required for --update"
  exec python3 "$SRC_DIR/tools/update.py"
fi

[[ "$PORT" =~ ^[1-9][0-9]{0,4}$ ]] && (( PORT <= 65535 )) || fail "port must be 1 through 65535"
[[ "$AI_MODEL" =~ ^[a-zA-Z0-9][a-zA-Z0-9._:/-]*$ ]] || fail "invalid model name"
[[ "$DATA_DIR" =~ ^/[a-zA-Z0-9._/-]+$ ]] || fail "use an absolute data directory without shell metacharacters"
[[ "/$DATA_DIR/" != */../* && "/$DATA_DIR/" != */./* ]] || fail "invalid data directory"
if command -v realpath >/dev/null 2>&1 && realpath -m / >/dev/null 2>&1; then
  DATA_DIR="$(realpath -m -- "$DATA_DIR")" || fail "cannot resolve data directory"
fi
[[ "$DATA_DIR" =~ ^/[a-zA-Z0-9._/-]+$ ]] || fail "invalid resolved data directory"
[[ "$DATA_DIR" == /*/* ]] || fail "choose a dedicated application data directory"
case "$DATA_DIR/" in
  "$APP_DIR/"*|"$VENV_DIR/"*) fail "store data outside the application and virtual environment" ;;
esac
if [ "$LOOPBACK" = 0 ] && [ "$NO_TLS" = 1 ]; then fail "--lan requires TLS"; fi

# ---------------------------------------------------------------- detect system
say "Inspecting system…"
OS_NAME="Linux"
if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  OS_NAME="${PRETTY_NAME:-Linux}"
fi
ARCH="$(uname -m)"
CPU="$(nproc 2>/dev/null || grep -c '^processor' /proc/cpuinfo 2>/dev/null || echo 0)"
MEM_MB="$(awk '/MemTotal/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 0)"
FREE_GB="$(df -Pk "${SRC_DIR}" | awk 'NR==2 {printf "%d", $4/1024/1024}')"

PKG=none
if command -v apt-get >/dev/null 2>&1; then PKG=apt
elif command -v dnf >/dev/null 2>&1; then PKG=dnf
elif command -v yum >/dev/null 2>&1; then PKG=yum
elif command -v pacman >/dev/null 2>&1; then PKG=pacman
elif command -v zypper >/dev/null 2>&1; then PKG=zypper
elif command -v apk >/dev/null 2>&1; then PKG=apk
fi

INIT=none
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then INIT=systemd
elif command -v rc-service >/dev/null 2>&1 && { [ -d /run/openrc ] || [ -x /sbin/openrc-run ]; }; then INIT=openrc
elif command -v runsvdir >/dev/null 2>&1 && { [ -d /etc/sv ] || [ -d /etc/service ]; }; then INIT=runit
elif [ -d /etc/init.d ] && [ -x /sbin/service ]; then INIT=sysv
fi

HAS_PY=0; command -v python3 >/dev/null 2>&1 && HAS_PY=1
PYVER="$([ "$HAS_PY" = 1 ] && python3 -c 'import sys;print("%d.%d"%sys.version_info[:2])' || echo none)"
PORT_FREE=1
if command -v ss >/dev/null 2>&1 && ss -ltn 2>/dev/null | awk '{print $4}' | grep -E "[:.]${PORT}$" >/dev/null; then PORT_FREE=0; fi

LAN_IP="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1; i<=NF; i++) if ($i == "src") {print $(i+1); exit}}' || true)"
if [ -z "$LAN_IP" ]; then LAN_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"; fi
if [ -z "$LAN_IP" ]; then LAN_IP="127.0.0.1"; fi
if [ "$LOOPBACK" = 1 ]; then BIND_HOST="127.0.0.1"; else BIND_HOST="0.0.0.0"; fi

cat <<EOF
  OS:        ${OS_NAME} (${ARCH})
  Package:   ${PKG}        Init: ${INIT}
  CPU:       ${CPU} cores
  Memory:    ${MEM_MB} MB
  Free disk: ${FREE_GB} GB
  Python:    ${PYVER}
  Port ${PORT}: $([ "$PORT_FREE" = 1 ] && echo free || echo IN USE)
  Bind:      ${BIND_HOST}:${PORT} (LAN IP: ${LAN_IP})
  Local AI:  $([ "$NO_AI" = 1 ] || [ -n "$OFFLINE_DIR" ] && echo "skipped (--no-ai or offline)" || echo "existing Ollama service + ${AI_MODEL}")
EOF

if [ "$PROFILE" = "" ]; then
  if   [ "$CPU" -ge 16 ] && [ "$MEM_MB" -ge 30000 ]; then PROFILE="performance"
  elif [ "$CPU" -ge 8 ]  && [ "$MEM_MB" -ge 14000 ]; then PROFILE="standard"
  else PROFILE="minimal"; fi
fi
case "$PROFILE" in minimal|standard|performance) ;; *) fail "profile must be minimal, standard, or performance" ;; esac
say "Selected profile: ${PROFILE} (minimal needs 4 CPU/8 GB/50 GB; standard 8/16/200; performance 16+/32+)"
[ "$CPU" -ge 4 ] || warn "Fewer than 4 CPU cores: expect lower ingest throughput."
[ "$MEM_MB" -ge 7500 ] || warn "Less than 8 GB RAM: expect slower searches."
[ "$FREE_GB" -ge 10 ] || warn "Less than 10 GB free disk: retention will fill it quickly."

if [ -n "$OFFLINE_DIR" ]; then
  [ -d "$OFFLINE_DIR/wheels" ] && [ -f "$OFFLINE_DIR/SHA256SUMS" ] || fail "offline bundle needs wheels and SHA256SUMS"
  (cd "$OFFLINE_DIR" && sha256sum -c SHA256SUMS >/dev/null) || fail "offline bundle checksum verification failed"
  SKIP_DEPS=1
fi

if [ "$CHECK_ONLY" = 1 ]; then
  say "Check complete. No changes were made."
  if ! command -v runuser >/dev/null 2>&1 && ! command -v su >/dev/null 2>&1; then
    warn "Missing runuser or su. On minimal Fedora, install util-linux."
  fi
  [ "$HAS_PY" = 1 ] || warn "python3 missing: run without --check to install it (${PKG})."
  exit 0
fi

# ---------------------------------------------------------------- plan
cat <<EOF

The installer will now:
  1. Install missing OS packages${PKG:+ with ${PKG}} (python3, venv/pip, openssl, curl, CA certificates).
  2. Create the system user '${SERVICE_USER}' and directories under ${DATA_DIR} (mode 0750).
  3. Copy the application to ${APP_DIR} and build a Python venv in ${VENV_DIR}.
  4. Install pinned requirements from requirements.txt (or wheels/ with --offline).
  5. Create a local application secret and, unless --no-tls, a self-signed TLS certificate.
  6. Write ${ENV_FILE} and initialise the database, rules, and playbooks.
  7. Install a '${INIT}' service named 'nyx4r4' listening on ${BIND_HOST}:${PORT}.
  8. Use an existing local Ollama service to pull ${AI_MODEL} unless --no-ai or --offline is given.
  9. Schedule a daily backup (02:30) with retention (NYX4R4_BACKUP_KEEP, default 14).
 10. Wait for /healthz, then print the console URL and the one-time administrator password.
The running service makes no outbound call for core functions. Local AI uses only 127.0.0.1.
For remote agents use --lan with TLS and configure an IP allowlist in Settings → Network.
Use --lan for remote agents over TLS, --offline <dir> for no-network installs, --skip-deps to skip
package installs, --no-ai to skip Ollama, --mcp to create a read+write MCP token for AI agents.
Existing data in ${DATA_DIR} is kept.
EOF

[ "$(id -u)" = 0 ] || fail "Run as root (sudo ./install.sh), or use the manual venv flow in README.md."
[ "$PORT_FREE" = 1 ] || fail "Port ${PORT} is in use. Choose another with --port."

# ---------------------------------------------------------------- OS dependencies
install_deps() {
  case "$PKG" in
    apt)
      say "Installing OS packages with apt-get…"
      apt-get update -qq
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
        python3 python3-venv python3-pip openssl curl ca-certificates iproute2 >/dev/null
      ;;
    dnf)
      say "Installing OS packages with dnf…"
      dnf install -y -q python3 python3-pip openssl curl ca-certificates iproute util-linux >/dev/null
      ;;
    yum)
      say "Installing OS packages with yum…"
      yum install -y -q python3 python3-pip openssl curl ca-certificates iproute util-linux >/dev/null
      ;;
    pacman)
      say "Installing OS packages with pacman…"
      pacman -Sy --noconfirm --needed python python-pip openssl curl ca-certificates iproute2 >/dev/null
      ;;
    zypper)
      say "Installing OS packages with zypper…"
      zypper --non-interactive --quiet install python3 python3-pip openssl curl ca-certificates iproute2 >/dev/null
      ;;
    apk)
      say "Installing OS packages with apk…"
      apk add --no-cache python3 py3-pip openssl curl ca-certificates iproute2 >/dev/null
      ;;
    *)
      warn "No supported package manager found. Install python3 (3.11+), venv, openssl, and curl manually."
      ;;
  esac
}

has_user_switch() {
  command -v runuser >/dev/null 2>&1 || command -v su >/dev/null 2>&1
}

NEED_DEPS=0
has_user_switch || NEED_DEPS=1
[ "$HAS_PY" = 1 ] || NEED_DEPS=1
if [ "$HAS_PY" = 1 ]; then
  python3 -m venv --help >/dev/null 2>&1 || NEED_DEPS=1
  python3 -c 'import ensurepip' >/dev/null 2>&1 || NEED_DEPS=1
fi
[ "$NO_TLS" = 1 ] || command -v openssl >/dev/null 2>&1 || NEED_DEPS=1
if [ "$NEED_DEPS" = 1 ]; then
  if [ -n "$OFFLINE_DIR" ]; then
    fail "Install Python, ensurepip, venv, OpenSSL and runuser or su from the offline OS mirror before retrying."
  fi
  if [ "$SKIP_DEPS" = 1 ]; then
    warn "--skip-deps set: not installing missing packages."
  else
    install_deps || fail "Package installation failed. Install python3 (3.11+), venv, openssl, and curl, then retry with --skip-deps."
  fi
  HAS_PY=0; command -v python3 >/dev/null 2>&1 && HAS_PY=1
  PYVER="$([ "$HAS_PY" = 1 ] && python3 -c 'import sys;print("%d.%d"%sys.version_info[:2])' || echo none)"
fi

has_user_switch || fail "Install runuser or su before setup. On minimal Fedora, install util-linux."
[ "$HAS_PY" = 1 ] || fail "python3 is required (3.11 or newer)."
python3 - <<'PY' || fail "Python 3.11 or newer is required. Install a newer python3 and retry."
import sys
sys.exit(0 if sys.version_info >= (3, 11) else 1)
PY
[ "$PYVER" = "3.14" ] && warn "Python 3.14 is newer than the tested baseline (3.11–3.13); validate your workload before deployment."

# ---------------------------------------------------------------- user and directories
if ! id "$SERVICE_USER" >/dev/null 2>&1; then
  if command -v useradd >/dev/null 2>&1; then
    useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin "$SERVICE_USER" 2>/dev/null || \
      useradd -r -d "$DATA_DIR" -s /sbin/nologin "$SERVICE_USER"
  elif command -v adduser >/dev/null 2>&1; then
    if ! grep -q "^$SERVICE_USER:" /etc/group; then
      addgroup -S "$SERVICE_USER"
    fi
    adduser -S -D -H -G "$SERVICE_USER" -h "$DATA_DIR" -s /sbin/nologin "$SERVICE_USER"
  else
    fail "Cannot create the '${SERVICE_USER}' user: neither useradd nor adduser exists."
  fi
fi

# Repair a previous BusyBox install interrupted before the group existed.
if [ "$PKG" = apk ] && ! grep -q "^$SERVICE_USER:" /etc/group; then
  addgroup -S "$SERVICE_USER"
  addgroup "$SERVICE_USER" "$SERVICE_USER"
fi

mkdir -p /opt/nyx4r4 && chmod 0755 /opt/nyx4r4
mkdir -p "$DATA_DIR" "$DATA_DIR/logs" "$DATA_DIR/reports" "$DATA_DIR/evidence" "$DATA_DIR/certs" "$DATA_DIR/backups" "$DATA_DIR/import"
chown "$SERVICE_USER:$SERVICE_USER" "$DATA_DIR" "$DATA_DIR"/{logs,reports,evidence,certs,backups,import}
chmod 0750 "$DATA_DIR" "$DATA_DIR/logs" "$DATA_DIR/evidence" "$DATA_DIR/certs" "$DATA_DIR/backups"
chmod 0750 "$DATA_DIR/reports" "$DATA_DIR/import"

# Stop a running service before replacing files.
case "$INIT" in
  systemd) systemctl stop nyx4r4 2>/dev/null || true ;;
  openrc) rc-service nyx4r4 stop 2>/dev/null || true ;;
  runit) sv stop nyx4r4 2>/dev/null || true ;;
  sysv) service nyx4r4 stop 2>/dev/null || true ;;
esac

# ---------------------------------------------------------------- code and venv
say "Installing application files to ${APP_DIR}…"
rm -rf "$APP_DIR"
mkdir -p "$APP_DIR"
for item in backend frontend agent detections playbooks deploy tools requirements.txt LICENSE NOTICE README.md; do
  if [ -e "$SRC_DIR/$item" ]; then cp -R "$SRC_DIR/$item" "$APP_DIR/"; fi
done
chmod 0755 "$APP_DIR/agent/nyx4r4_mcp_stdio.py" 2>/dev/null || true

if [ ! -x "$VENV_DIR/bin/python" ]; then
  say "Creating virtual environment…"
  python3 -m venv "$VENV_DIR" || fail "Could not create a venv. Install the distro venv package (python3-venv / python3.12-venv) and retry."
fi
if [ -n "$OFFLINE_DIR" ]; then
  [ -d "$OFFLINE_DIR/wheels" ] || fail "offline bundle needs a wheels/ directory: $OFFLINE_DIR/wheels"
  say "Installing Python requirements from offline wheels…"
  "$VENV_DIR/bin/python" -m pip install --quiet --disable-pip-version-check --no-index \
    --find-links "$OFFLINE_DIR/wheels" -r "$APP_DIR/requirements.txt" || fail "Offline requirements install failed."
else
  say "Installing Python requirements (requirements.txt)…"
  "$VENV_DIR/bin/python" -m pip install --quiet --disable-pip-version-check --upgrade pip 2>/dev/null || true
  "$VENV_DIR/bin/python" -m pip install --quiet --disable-pip-version-check -r "$APP_DIR/requirements.txt" \
    || fail "Requirements install failed. Check network access, or use --offline <bundle-dir>."
fi

# ---------------------------------------------------------------- secrets and certificate
if [ ! -f "$DATA_DIR/secret.key" ]; then
  python3 -c 'import secrets;print(secrets.token_urlsafe(48))' > "$DATA_DIR/secret.key"
  chmod 0600 "$DATA_DIR/secret.key"
fi
chown "$SERVICE_USER:$SERVICE_USER" "$DATA_DIR/secret.key"

TLS_CERT="$DATA_DIR/certs/nyx4r4.crt"
TLS_KEY="$DATA_DIR/certs/nyx4r4.key"
if [ "$NO_TLS" = 0 ]; then
  if [[ ( -f "$TLS_CERT" && ! -s "$TLS_KEY" ) || ( -f "$TLS_KEY" && ! -s "$TLS_CERT" ) ]]; then
    fail "Incomplete TLS certificate and key pair. Restore the missing file before continuing."
  fi
  if [ ! -f "$TLS_CERT" ]; then
    if command -v openssl >/dev/null 2>&1; then
      say "Generating a self-signed certificate for localhost…"
      if openssl req -x509 -newkey rsa:3072 -sha256 -days 825 -nodes \
        -keyout "$TLS_KEY" -out "$TLS_CERT" \
        -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:${LAN_IP}" >/dev/null 2>&1; then
        chmod 0600 "$TLS_KEY"
        chown "$SERVICE_USER:$SERVICE_USER" "$TLS_KEY" "$TLS_CERT"
      else
        rm -f "$TLS_KEY" "$TLS_CERT"
        warn "openssl could not create the certificate (OpenSSL 1.1.1 or newer is needed). Continuing without TLS on loopback."
        NO_TLS=1
      fi
    else
      warn "openssl not found: continuing without TLS (loopback only)."
      NO_TLS=1
    fi
  fi
else
  warn "TLS disabled by flag. Keep the console on loopback or behind a TLS proxy."
fi

if [ "$NO_TLS" = 1 ]; then
  LOOPBACK=1
  BIND_HOST=127.0.0.1
fi

# ---------------------------------------------------------------- environment file
{
  echo "NYX4R4_DATA=${DATA_DIR}"
  echo "NYX4R4_HOST=${BIND_HOST}"
  if [ "$LOOPBACK" = 0 ]; then echo "NYX4R4_ALLOW_PUBLIC_BIND=1"; fi
  echo "NYX4R4_PORT=${PORT}"
  echo "NYX4R4_PROFILE=${PROFILE}"
  echo "NYX4R4_RETENTION_DAYS=90"
  echo "NYX4R4_SESSION_HOURS=12"
  echo "NYX4R4_SCHEDULER=1"
  if [ -n "$OFFLINE_DIR" ]; then echo "NYX4R4_CHECK_UPDATES=0"; fi
  if [ "$NO_AI" = 1 ] || [ -n "$OFFLINE_DIR" ]; then echo "NYX4R4_AI_DISABLED=1"; fi
  echo "NYX4R4_MAINTENANCE_INTERVAL=300"
  echo "NYX4R4_BACKUP_KEEP=14"
  echo "# Server-side local AI runtime (Ollama). Core functions work without a model."
  echo "NYX4R4_OLLAMA_URL=http://127.0.0.1:11434"
  echo "NYX4R4_LLM_MODEL=${AI_MODEL}"
  if [ "$NO_TLS" = 0 ]; then
    echo "NYX4R4_TLS_CERT=${TLS_CERT}"
    echo "NYX4R4_TLS_KEY=${TLS_KEY}"
  fi
} > "$ENV_FILE"
chmod 0640 "$ENV_FILE"
chown "root:${SERVICE_USER}" "$ENV_FILE"

run_as_service() {
  # Run one shell command as the service user with /etc/nyx4r4.env loaded.
  local cmd="$1"
  local full="set -a; . ${ENV_FILE}; set +a; PYTHONPATH=${APP_DIR}/backend ${cmd}"
  if command -v runuser >/dev/null 2>&1; then
    runuser -u "$SERVICE_USER" -- sh -c "$full"
  else
    su -s /bin/sh "$SERVICE_USER" -c "$full"
  fi
}

# ---------------------------------------------------------------- database init
# The init output contains the one-time admin password. Keep it in a private temp file and remove it.
INIT_LOG="$(mktemp)"
chmod 0600 "$INIT_LOG"
trap 'rm -f "$INIT_LOG"' EXIT
say "Initialising database and baseline content…"
run_as_service "${VENV_DIR}/bin/python -m nyx4r4 init" > "$INIT_LOG" 2>&1 \
  || fail "Database initialisation failed. Check service account permissions and disk capacity."
rm -f "$INIT_LOG"

# ---------------------------------------------------------------- local AI runtime (default)
if [ "$NO_AI" = 1 ]; then
  warn "Local AI skipped (--no-ai or offline). Core detection, SOAR, and audit do not need a model."
elif [ -n "$OFFLINE_DIR" ]; then
  warn "Offline install: Ollama install skipped. Install it from your offline mirror later or run deploy/setup-ai.sh."
else
  if ! command -v ollama >/dev/null 2>&1; then
    warn "To enable AI, install Ollama from a trusted package source, start it and run deploy/setup-ai.sh."
  elif ! curl -fsS -m 3 --noproxy '*' http://127.0.0.1:11434/api/tags >/dev/null 2>&1; then
    warn "Local Ollama is offline. Start it separately and run deploy/setup-ai.sh."
  else
    export OLLAMA_HOST=http://127.0.0.1:11434
    if ollama list 2>/dev/null | awk -v model="$AI_MODEL" '$1==model {found=1} END {exit !found}' ; then
      say "Model ${AI_MODEL} is already present."
    else
      say "Pulling model ${AI_MODEL} (one-time download, may take several minutes)…"
      if command -v timeout >/dev/null 2>&1; then
        timeout 900 ollama pull "${AI_MODEL}" >/dev/null 2>&1 || warn "Model pull did not finish. Run 'ollama pull ${AI_MODEL}' later."
      else
        ollama pull "${AI_MODEL}" >/dev/null 2>&1 || warn "Model pull did not finish. Run 'ollama pull ${AI_MODEL}' later."
      fi
    fi
  fi
fi

# ---------------------------------------------------------------- service manager
SCHEME=$([ "$NO_TLS" = 0 ] && echo https || echo http)
export SCHEME

case "$INIT" in
  systemd)
    install -m 0644 "$SRC_DIR/deploy/nyx4r4.service" /etc/systemd/system/nyx4r4.service
    install -m 0644 "$SRC_DIR/deploy/nyx4r4-backup.service" /etc/systemd/system/nyx4r4-backup.service
    install -m 0644 "$SRC_DIR/deploy/nyx4r4-backup.timer" /etc/systemd/system/nyx4r4-backup.timer
    # The unit hardening must allow writes to the chosen data directory.
    if [ "$DATA_DIR" != "/var/lib/nyx4r4" ]; then
      SAFE_DATA_DIR="${DATA_DIR//&/\\&}"
      SAFE_DATA_DIR="${SAFE_DATA_DIR//#/\\#}"
      for unit in /etc/systemd/system/nyx4r4.service /etc/systemd/system/nyx4r4-backup.service; do
        sed -i "s#/var/lib/nyx4r4#${SAFE_DATA_DIR}#g" "$unit"
      done
      case "$DATA_DIR" in
        /home/*|/root/*)
          for unit in /etc/systemd/system/nyx4r4.service /etc/systemd/system/nyx4r4-backup.service; do
            sed -i "s#ProtectHome=true#ProtectHome=false#g" "$unit"
          done
          warn "Data directory is under /home or /root: ProtectHome is disabled for the service. Use /var or /srv in production."
          ;;
      esac
    fi
    systemctl daemon-reload
    systemctl enable nyx4r4 >/dev/null 2>&1 || true
    systemctl restart nyx4r4
    systemctl enable --now nyx4r4-backup.timer >/dev/null 2>&1 || warn "Could not enable the backup timer."
    ;;
  openrc)
    install -m 0755 "$SRC_DIR/deploy/nyx4r4.openrc" /etc/init.d/nyx4r4
    rc-update add nyx4r4 default >/dev/null 2>&1 || true
    rc-service nyx4r4 restart
    ;;
  runit)
    SVDIR=""
    for d in /etc/service /var/service /service; do [ -d "$d" ] && SVDIR="$d" && break; done
    mkdir -p /etc/sv/nyx4r4
    if command -v chpst >/dev/null 2>&1; then RUN_AS="chpst -u ${SERVICE_USER}"; else RUN_AS="runuser -u ${SERVICE_USER} --"; fi
    cat > /etc/sv/nyx4r4/run <<EOF
#!/bin/sh
exec 2>&1
cd ${APP_DIR} || exit 1
exec ${RUN_AS} sh -c "set -a; . ${ENV_FILE}; set +a; PYTHONPATH=${APP_DIR}/backend exec ${VENV_DIR}/bin/python -m nyx4r4 serve"
EOF
    chmod 0755 /etc/sv/nyx4r4/run
    if [ -n "$SVDIR" ]; then
      ln -sfn /etc/sv/nyx4r4 "$SVDIR/nyx4r4"
      sv restart nyx4r4 2>/dev/null || true
    else
      warn "runit service dir not found. Link /etc/sv/nyx4r4 into your service directory."
    fi
    ;;
  sysv)
    install -m 0755 "$SRC_DIR/deploy/nyx4r4.initd" /etc/init.d/nyx4r4
    if command -v update-rc.d >/dev/null 2>&1; then update-rc.d nyx4r4 defaults >/dev/null 2>&1 || true
    elif command -v chkconfig >/dev/null 2>&1; then chkconfig --add nyx4r4 >/dev/null 2>&1 || true; fi
    service nyx4r4 restart
    ;;
  *)
    warn "No supported init system found. Start manually with:"
    echo "  runuser -u ${SERVICE_USER} -- sh -c 'set -a; . ${ENV_FILE}; set +a; PYTHONPATH=${APP_DIR}/backend exec ${VENV_DIR}/bin/python -m nyx4r4 serve'"
    ;;
esac

# Daily backup for non-systemd init systems that have cron.
if [ "$INIT" != "systemd" ] && [ -d /etc/cron.d ]; then
  cat > /etc/cron.d/nyx4r4-backup <<EOF
# Daily RAVXOR NYXARA backup at 02:30. Archives stay in ${DATA_DIR}/backups.
30 2 * * * ${SERVICE_USER} set -a; . ${ENV_FILE}; set +a; PYTHONPATH=${APP_DIR}/backend ${VENV_DIR}/bin/python -m nyx4r4 backup >/dev/null 2>&1
EOF
  chmod 0644 /etc/cron.d/nyx4r4-backup
fi

# ---------------------------------------------------------------- health wait
wait_health() {
  local scheme="$1" i=0
  while [ "$i" -lt 30 ]; do
    if "$VENV_DIR/bin/python" - "$scheme" "$PORT" <<'PY' >/dev/null 2>&1
import ssl, sys, urllib.request
scheme, port = sys.argv[1], sys.argv[2]
ctx = ssl._create_unverified_context() if scheme == "https" else None
urllib.request.urlopen(f"{scheme}://127.0.0.1:{port}/healthz", timeout=3, context=ctx).read()
PY
    then return 0; fi
    i=$((i + 1)); sleep 1
  done
  return 1
}

if [ "$INIT" != "none" ]; then
  say "Waiting for health check on 127.0.0.1:${PORT}…"
  if ! wait_health "$SCHEME"; then
    warn "Service did not become healthy. Check the service logs."
    if [ "$INIT" = "systemd" ]; then journalctl -u nyx4r4 -n 30 --no-pager || true; fi
    fail "Installation incomplete. Fix the error and restart the nyx4r4 service."
  fi
fi

# ---------------------------------------------------------------- optional MCP token
MCP_OUTPUT=""
if [ "$WITH_MCP" = 1 ]; then
  say "Creating a read-only MCP agent token…"
  MCP_OUTPUT="$(run_as_service "${VENV_DIR}/bin/python -m nyx4r4 mcp-token --name installer-agent" 2>&1 || true)"
fi

# ---------------------------------------------------------------- finish
echo
say "RAVXOR NYXARA 1.2.0 is installed and running."
echo "  Console:  ${SCHEME}://localhost:${PORT}"
echo "  Admin:    admin@nyx4r4.local"
if [ -f "$DATA_DIR/initial-admin.txt" ]; then
  echo "  One-time password:"
  grep '^Password:' "$DATA_DIR/initial-admin.txt" | sed 's/^/    /' || true
  echo "  (also in ${DATA_DIR}/initial-admin.txt, mode 0600; deleted after the first password change)"
fi
if [ -n "$MCP_OUTPUT" ]; then
  echo
  echo "  MCP agent access (keep this token secret):"
  echo "$MCP_OUTPUT" | grep -E 'Token|Scopes|NYX4R4_API_KEY|Tenant' | sed 's/^/    /' || true
fi
echo
echo "  Next: open the console, sign in, set your own password, enrol MFA, run the onboarding wizard."
if [ "$LOOPBACK" = 1 ]; then
  echo "  Console listens on 127.0.0.1 only (--loopback). Use a TLS reverse proxy for remote access."
else
  echo "  Console listens on ${BIND_HOST}:${PORT}. Open https://${LAN_IP}:${PORT}."
  echo "  Add an IP allowlist in Settings → Network if the LAN is not fully trusted. Agent installers are on the sign-in screen."
fi
echo "  Local AI: ${NYX4R4_OLLAMA_URL:-http://127.0.0.1:11434} (${AI_MODEL}) — configure in AI & MCP if offline."
echo "  AI agents: MCP endpoint POST /mcp; desktop bridge ${APP_DIR}/agent/nyx4r4_mcp_stdio.py. See docs/mcp.md."
echo "  Backups: daily, in ${DATA_DIR}/backups. Logs: journalctl -u nyx4r4 -f (systemd). Docs: ${APP_DIR}/README.md"
