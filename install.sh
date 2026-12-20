#!/usr/bin/env bash
# RAVXOR NYXARA installer v1.5.0 (single node, Linux).
# Supports: Debian/Ubuntu (apt), Fedora/RHEL/Rocky/Alma (dnf/yum), Arch (pacman),
# openSUSE/SLES (zypper), Alpine (apk). Init: systemd, OpenRC, runit, SysV.
# Usage: sudo ./install.sh [--port 9999] [--profile minimal|standard|performance]
#        [--offline <bundle-dir>] [--no-tls] [--skip-deps] [--mcp] [--check]
#        [--quiet|--verbose] [--no-ai] [--loopback|--lan] [--update]
# --training | --deployment managed-soc|hybrid|in-house|air-gapped|cloud [--modules all|core|ai,business,honeypot]
# Deployment defaults to LAN with TLS. Use --loopback for this host only and --no-ai to skip model setup.
set -euo pipefail

PORT="${NYX4R4_PORT:-9999}"
PROFILE=""
OFFLINE_DIR=""
NO_TLS=0
CHECK_ONLY=0
SKIP_DEPS=0
WITH_MCP=0
NO_AI=0
AI_TIER=auto
ASK_TIER=0
LOOPBACK=""
DEPLOYMENT=""
MODULES=""
UPDATE_ONLY=0
AI_MODEL="${NYX4R4_LLM_MODEL:-qwen2.5:3b-instruct}"
DATA_DIR="${NYX4R4_DATA:-/var/lib/nyx4r4}"
SERVICE_USER="nyx4r4"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_DIR="/opt/nyx4r4/app"
VENV_DIR="/opt/nyx4r4/venv"
ENV_FILE="/etc/nyx4r4.env"

QUIET=0
VERBOSE=0
STEP=0
LOG=""
COLOR=""
RESET=""
if [ -t 1 ] && [ -z "${NO_COLOR+x}" ] && [ "${TERM:-dumb}" != dumb ]; then
  COLOR=$'\033[1;36m'
  RESET=$'\033[0m'
fi
record() {
  if [ -n "$LOG" ]; then printf '%ss %s\n' "$SECONDS" "$*" >> "$LOG"; fi
}
say() {
  record "$*"
  if [ "$QUIET" = 0 ]; then printf '%s[NYXARA]%s %s\n' "$COLOR" "$RESET" "$*"; fi
}
warn() { record "WARN $*"; printf 'WARN  %s\n' "$*" >&2; }
fail() {
  record "FAIL $*"
  printf 'FAIL  %s\nNext check: bash install.sh --check --verbose\n' "$*" >&2
  if [ -n "$LOG" ]; then printf 'Progress log: %s\n' "$LOG" >&2; fi
  exit 1
}
stage() {
  local n="$1" label="$2" bars
  if [ "$STEP" -gt 0 ]; then say "OK  [$STEP/9]  ${SECONDS}s elapsed"; fi
  STEP="$n"
  printf -v bars '%*s' "$((n-1))" ''
  say "[$n/9] [${bars// /#}$(printf '%*s' "$((10-n))" '')] $(((n-1)*100/9))%  $label"
}

while [ $# -gt 0 ]; do
  case "$1" in
    --training) DEPLOYMENT=training; shift ;;
    --deployment) [ "$#" -ge 2 ] || fail "Specify a deployment type"; DEPLOYMENT="$2"; shift 2 ;;
    --modules) [ "$#" -ge 2 ] || fail "Specify modules"; MODULES="$2"; shift 2 ;;
    --quiet) QUIET=1; VERBOSE=0; shift ;;
    --verbose) VERBOSE=1; QUIET=0; shift ;;
    --port) [ "$#" -ge 2 ] || fail "--port needs a value"; PORT="$2"; shift 2 ;;
    --profile) [ "$#" -ge 2 ] || fail "--profile needs a value"; PROFILE="$2"; shift 2 ;;
    --offline) OFFLINE_DIR="${2:-}"; [ -n "$OFFLINE_DIR" ] || fail "--offline needs a bundle directory"; shift 2 ;;
    --no-tls) NO_TLS=1; shift ;;
    --skip-deps) SKIP_DEPS=1; shift ;;
    --mcp) WITH_MCP=1; shift ;;
    --ai-tier) [ "$#" -ge 2 ] || fail "Supply low, medium or high"; AI_TIER="$2"; shift 2 ;;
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


# ---------------------------------------------------------------- detect system
if [ "$QUIET" = 0 ]; then
  printf '%s' "$COLOR"
  cat <<'LOGO'
 N   N  Y   Y  X   X    A    RRRR     A
 NN  N   Y Y    X X    A A   R   R   A A
 N N N    Y      X    AAAAA  RRRR   AAAAA
 N  NN    Y     X X   A   A  R  R   A   A
 N   N    Y    X   X  A   A  R   R  A   A
NYXARA by Eftekhar Alam Pranto
v1.5.0
LOGO
  printf '%s' "$RESET"
fi
if [ -z "$DEPLOYMENT" ] && [ -n "$OFFLINE_DIR" ]; then DEPLOYMENT=air-gapped; fi
if [ -z "$DEPLOYMENT" ] && [ -t 0 ] && [ -t 1 ] && [ "$QUIET" = 0 ]; then
  ASK_TIER=1
  read -r -p "1 Training/Learning | 2 Deployment [2] " choice
  case "$choice" in
    1) DEPLOYMENT=training ;;
    2|"")
      read -r -p "1 Managed SOC | 2 Hybrid | 3 In-house | 4 Air-gapped | 5 Cloud [3] " site
      case "$site" in
        1) DEPLOYMENT=managed-soc ;; 2) DEPLOYMENT=hybrid ;; 3|"") DEPLOYMENT=in-house ;;
        4) DEPLOYMENT=air-gapped ;; 5) DEPLOYMENT=cloud ;; *) fail "Unknown deployment" ;;
      esac
      if [ -z "$LOOPBACK" ]; then
        read -r -p "Listen on all IPv4 interfaces with TLS? Restrict access at the firewall. [Y/n] " reach
        case "$reach" in n|N|no|No) LOOPBACK=1 ;; y|Y|yes|"") LOOPBACK=0 ;; *) fail "Unknown network choice" ;; esac
      fi ;;
    *) fail "Unknown installation mode" ;;
  esac
  if [ -z "$MODULES" ]; then
    read -r -p "Modules: all, core, or comma-separated ai,business,honeypot [all] " MODULES
  fi
fi
DEPLOYMENT=${DEPLOYMENT:-in-house}
case "$DEPLOYMENT" in
  training) LOOPBACK=${LOOPBACK:-1} ;;
  air-gapped)
    [ -n "$OFFLINE_DIR" ] || OFFLINE_DIR="$SRC_DIR"
    NO_AI=1 ;;
  in-house|hybrid|cloud|managed-soc) ;;
  *) fail "Choose managed-soc, hybrid, in-house, air-gapped or cloud" ;;
esac
if [ "$NO_TLS" = 1 ]; then
  [ "$LOOPBACK" != 0 ] || fail "--lan requires TLS"
  LOOPBACK=1
fi
LOOPBACK=${LOOPBACK:-0}
MODULES=${MODULES:-all}
case "$MODULES" in
  all) MODULES=ai,business,honeypot ;;
  core) ;;
  *) [[ "$MODULES" =~ ^(ai|business|honeypot)(,(ai|business|honeypot))*$ ]] || fail "Invalid module list" ;;
esac
case ",$MODULES," in *,ai,*) ;; *) NO_AI=1 ;; esac
if [ -n "$OFFLINE_DIR" ]; then NO_AI=1; fi
if [ "$CHECK_ONLY" = 0 ] && [ "$(id -u)" = 0 ]; then
  LOG="$(mktemp /var/log/nyx4r4-install.XXXXXX)"
  chmod 0600 "$LOG"
  say "Progress log: $LOG"
fi
stage 1 "Checking system"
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

recommended=low
if (( CPU >= 8 && MEM_MB >= 15000 && FREE_GB >= 20 )); then recommended=high
elif (( CPU >= 4 && MEM_MB >= 7500 && FREE_GB >= 10 )); then recommended=medium; fi
if [[ "$NO_AI" == 0 && "$ASK_TIER" == 1 && "$AI_TIER" == auto ]]; then
  read -r -p "Local AI tier low / medium / high [$recommended] " AI_TIER || AI_TIER=auto
fi
AI_TIER=${AI_TIER:-auto}
if [[ "$AI_TIER" == auto ]]; then AI_TIER="$recommended"; fi
case "$AI_TIER" in
 low) model=qwen2.5:0.5b ;;
 medium) model=qwen2.5:3b-instruct ;;
 high) model=qwen2.5:7b ;;
 *) fail "Use --ai-tier low, medium or high" ;;
esac
AI_MODEL=${NYX4R4_LLM_MODEL:-$model}
if (( NO_AI == 0 && (MEM_MB < 3500 || FREE_GB < 4 || CPU < 2) )); then
  warn "Limited resources. Skipping model download. Deterministic analysis remains available."
  SKIP_MODEL=1
else
  SKIP_MODEL=0
fi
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

if [ "$QUIET" = 0 ]; then
cat <<EOF
  Mode:      $DEPLOYMENT | Modules: $MODULES
  OS:        ${OS_NAME} (${ARCH})
  Package:   ${PKG}        Init: ${INIT}
  CPU:       ${CPU} cores
  Memory:    ${MEM_MB} MB
  Free disk: ${FREE_GB} GB
  Python:    ${PYVER}
  Port ${PORT}: $([ "$PORT_FREE" = 1 ] && echo free || echo IN USE)
  Bind:      ${BIND_HOST}:${PORT} (LAN IP: ${LAN_IP})
  Local AI:  $([ "$NO_AI" = 1 ] || [ -n "$OFFLINE_DIR" ] && echo "skipped (--no-ai or offline)" || echo "tier $AI_TIER (recommended $recommended) + ${AI_MODEL}")
EOF
fi
if [ "$VERBOSE" = 1 ]; then say "Source $SRC_DIR | data $DATA_DIR | service $INIT"; fi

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
  say "OK  Check complete. No changes were made."
  if ! command -v runuser >/dev/null 2>&1 && ! command -v su >/dev/null 2>&1; then
    warn "Missing runuser or su. On minimal Fedora, install util-linux."
  fi
  [ "$HAS_PY" = 1 ] || warn "python3 missing: run without --check to install it (${PKG})."
  exit 0
fi

# ---------------------------------------------------------------- plan
say "Plan: provision a dedicated service user, local database, console and backup configuration."
say "Existing data in $DATA_DIR is retained. Back up before upgrading."
[ "$(id -u)" = 0 ] || fail "Run as root (sudo ./install.sh), or use the manual venv flow in README.md."
[ "$PORT_FREE" = 1 ] || fail "Port ${PORT} is in use. Choose another with --port."

# ---------------------------------------------------------------- OS dependencies
stage 2 "Installing OS prerequisites"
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
stage 3 "Preparing service account"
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
stage 4 "Installing application and verified Python packages"
say "Installing application files to ${APP_DIR}…"
rm -rf "$APP_DIR"
# Normalize only the installed tree. A private checkout can have 0700/0600 modes.
install_code() {
mkdir -p "$APP_DIR"
for item in backend frontend agent detections playbooks deploy tools requirements.txt LICENSE NOTICE README.md; do
  if [ -e "$SRC_DIR/$item" ]; then cp -R "$SRC_DIR/$item" "$APP_DIR/"; fi
done
chmod u+x "$APP_DIR/agent/nyx4r4_mcp_stdio.py"
chgrp -Rh "$SERVICE_USER" "$APP_DIR"
chmod -R u=rwX,g=rX,o= "$APP_DIR"
}
install_code

# Make new interpreter libraries readable without relaxing the mask for secrets.
(
umask 022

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
  "$VENV_DIR/bin/python" -m pip install --quiet --disable-pip-version-check -r "$APP_DIR/requirements.txt" \
    || fail "Requirements install failed. Check network access, or use --offline <bundle-dir>."
fi
)

# ---------------------------------------------------------------- secrets and certificate
stage 5 "Preparing keys and TLS"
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
  [ "$LOOPBACK" = 1 ] || fail "LAN requires TLS. Install OpenSSL and rerun the installer."
  LOOPBACK=1
  BIND_HOST=127.0.0.1
fi

# ---------------------------------------------------------------- environment file
stage 6 "Writing service configuration"
{
  echo "NYX4R4_DEPLOYMENT=$DEPLOYMENT"
  echo "NYX4R4_MODULES=$MODULES"
  if [ "$DEPLOYMENT" = training ]; then echo "NYX4R4_DEMO_MODE=1"; fi
  if [ -n "$OFFLINE_DIR" ]; then echo "NYX4R4_OFFLINE=1"; fi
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
stage 7 "Initializing database and rules"
# The init output contains the one-time admin password. Keep it in a private temp file and remove it.
INIT_LOG="$(mktemp)"
chmod 0600 "$INIT_LOG"
trap 'rm -f "$INIT_LOG"' EXIT
say "Initialising database and baseline content…"
FIRST_LOGIN=0
if [ ! -e "$DATA_DIR/initial-admin.txt" ] && [ ! -e "$DATA_DIR/nyx4r4.db" ]; then FIRST_LOGIN=1; fi
run_as_service "${VENV_DIR}/bin/python -m nyx4r4 init" > "$INIT_LOG" 2>&1 \
  || fail "Database initialisation failed. Check service account permissions and disk capacity."
rm -f "$INIT_LOG"

# ---------------------------------------------------------------- local AI runtime (default)
stage 8 "Checking optional local AI"
if [ "$SKIP_MODEL" = 1 ]; then
  warn "Use deploy/setup-ai.sh after increasing capacity."
elif [ "$NO_AI" = 1 ]; then
  warn "Local AI skipped (--no-ai or offline). Core detection, SOAR, and audit do not need a model."
elif [ -n "$OFFLINE_DIR" ]; then
  warn "Offline install: Ollama install skipped. Install it from your offline mirror later or run deploy/setup-ai.sh."
else
  if ! command -v ollama >/dev/null 2>&1 && [ "$SKIP_DEPS" = 0 ]; then
    say "Checking the configured distribution repositories for Ollama"
    case "$PKG" in
      apt) if apt-cache show ollama >/dev/null 2>&1; then DEBIAN_FRONTEND=noninteractive apt-get install -y ollama || warn "Ollama package unavailable"; fi ;;
      dnf|yum) "$PKG" install -y ollama || warn "Ollama package unavailable" ;;
      apk) apk add --no-cache ollama || warn "Ollama package unavailable" ;;
      pacman) pacman -S --needed --noconfirm ollama || warn "Ollama package unavailable" ;;
      zypper) zypper --non-interactive install ollama || warn "Ollama package unavailable" ;;
    esac
    if command -v ollama >/dev/null 2>&1 && [ "$INIT" = systemd ]; then
      systemctl enable --now ollama || warn "Start the local Ollama service separately"
      sleep 2
    fi
  fi
  if ! command -v ollama >/dev/null 2>&1; then
    warn "To enable AI, install Ollama from a trusted package source, start it and run deploy/setup-ai.sh."
  elif ! curl -fsS -m 3 --noproxy '*' http://127.0.0.1:11434/api/tags >/dev/null 2>&1; then
    warn "Local Ollama is offline. Start it separately and run deploy/setup-ai.sh."
  else
    export OLLAMA_HOST=http://127.0.0.1:11434
    if timeout 20 ollama list 2>/dev/null | awk -v model="$AI_MODEL" '$1==model {found=1} END {exit !found}' ; then
      say "Model ${AI_MODEL} is already present."
    else
      say "Pulling model ${AI_MODEL} (one-time download, may take several minutes)…"
      if command -v timeout >/dev/null 2>&1; then
        timeout 900 ollama pull "${AI_MODEL}" >/dev/null 2>&1 || warn "Model pull did not finish. Run 'ollama pull ${AI_MODEL}' later."
      else
        warn "No timeout command. Run ollama pull ${AI_MODEL} separately."
      fi
    fi
  fi
fi

# ---------------------------------------------------------------- service manager
stage 9 "Starting service"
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
  MCP_OUTPUT="$(mktemp /root/nyx4r4-mcp.XXXXXX)"
  chmod 0600 "$MCP_OUTPUT"
  run_as_service "${VENV_DIR}/bin/python -m nyx4r4 mcp-token --name installer-agent" > "$MCP_OUTPUT" || fail "Could not create MCP credentials."
fi

say "OK  [9/9] [#########] 100%  ${SECONDS}s elapsed"
if [ "$INIT" = none ]; then
  warn "No service manager detected. Start manually and verify /readyz."
else
  say "Service health check passed"
fi
echo "=== NYXARA by Eftekhar Alam Pranto | NYX4R4 1.5.0 ==="
echo "Profile: $DEPLOYMENT | Modules: $MODULES"
if [ "$LOOPBACK" = 0 ]; then echo "Network: https://$LAN_IP:$PORT (verify firewall and certificate)"; fi
echo "Console: $SCHEME://localhost:$PORT   Bind: $BIND_HOST"
if [ "$NO_TLS" = 0 ]; then openssl x509 -in "$TLS_CERT" -noout -sha256 -fingerprint; fi
if [ -f "$DATA_DIR/initial-admin.txt" ]; then
  if [ "$FIRST_LOGIN" = 1 ] && [ "$QUIET" = 0 ] && [ -t 1 ] && [ -t 0 ] && [ ! -L "$DATA_DIR/initial-admin.txt" ]; then
    printf '%s+--- ONE-TIME ADMIN PASSWORD ---+\n' "$COLOR"
    sed -n '/^Password: /p' "$DATA_DIR/initial-admin.txt"
    printf '+-------------------------------+%s\n' "$RESET"
  fi
  echo "First login: admin@nyx4r4.local | password file: $DATA_DIR/initial-admin.txt"
fi
if [ -n "$MCP_OUTPUT" ]; then echo "Private MCP credentials: $MCP_OUTPUT"; fi
echo "Verify the certificate, reset your password and enroll MFA."
echo "Backups: $DATA_DIR/backups | Verify scheduling and test restore."
echo "Next: open the setup guide and connect a test source."
