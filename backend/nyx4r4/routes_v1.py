"""Platform v1 endpoints: network control, agent installers, telemetry, honeypot, DLP, TI."""
from __future__ import annotations

import base64
import csv
import ipaddress
import json
import os
import re
import shlex
import shutil
import subprocess
from . import installer_signing
import socket
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
import urllib.error
import urllib.request

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse

from . import __version__, ai_runtime, backups, guardrail, honeypot, network_monitor, network_settings
from .auth import capabilities_for, require
from .config import settings, validate_tenant_setting
from .db import get_db, j, unj
from .security import audit, iso_in, new_token, token_hash, utcnow
from .soar import PlaybookError, next_case_no, parse_playbook

router = APIRouter(prefix="/api", tags=["platform"])
public_router = APIRouter(tags=["public"])
ROOT = Path(__file__).resolve().parents[2]

HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,119}$")
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{16,160}$")
URL_RE = re.compile(r"^https?://[A-Za-z0-9._~:/?#\[\]@!&()*+,;=%-]+$")

MAJOR_ACTIONS = (
    "settings.", "tenant.", "user.", "apikey.", "auth.mfa", "auth.password", "auth.recovery",
    "mode.change", "backup.create", "content.reload", "rule.publish", "playbook.import",
    "agent.enroll", "agent.revoke", "network.", "dlp.policy", "ti.config", "onboarding.posture",
    "alert.take_action", "ai.call.flagged",
)


def _get_setting(tenant_id: str, key: str, default: Any) -> Any:
    row = get_db().one("SELECT value_json FROM settings WHERE tenant_id=? AND key=?", (tenant_id, key))
    return unj(row["value_json"], default) if row else default


def _set_setting(tenant_id: str, key: str, value: Any) -> None:
    get_db().execute("INSERT OR REPLACE INTO settings (tenant_id, key, value_json, updated_at) VALUES (?,?,?,?)",
                     (tenant_id, key, j(value), utcnow()))


def _is_major(action: str) -> bool:
    return any(str(action).startswith(prefix) for prefix in MAJOR_ACTIONS)


# ------------------------------------------------------------------ network settings
@router.get("/network")
def get_network(request: Request) -> dict:
    require("read")(request)
    return network_settings.runtime()


@router.patch("/network")
def patch_network(payload: dict, request: Request) -> dict:
    user = require("manage_tenants")(request)
    patch = {k: payload[k] for k in ("lan_enabled", "allowlist_enabled", "allowed_cidrs",
                                     "client_mode", "server_url") if k in payload}
    if not patch:
        raise HTTPException(status_code=422, detail="no network settings in request")
    try:
        config = network_settings.save_config(patch)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    audit(user["tenant_id"], user["email"], "network.settings.update",
          detail={k: patch[k] for k in patch if k != "server_url"} | {"server_url_changed": "server_url" in patch})
    return {"ok": True, **network_settings.runtime(config)}


@router.get("/network/detect")
def detect_network(request: Request) -> dict:
    require("read")(request)
    return network_settings.detect()


@public_router.get("/api/setup/network-info")
def public_network_info(request: Request) -> dict:
    config = network_settings.load_config()
    detected = network_settings.detect()
    base = str(request.base_url).rstrip("/")
    if base.endswith("testserver"):
        base = detected["suggested_server_url"]
    return {
        "product": "RAVXOR NYXARA", "version": __version__,
        "server_url": config.get("server_url") or base,
        "lan_enabled": bool(config.get("lan_enabled")),
        "allowlist_enabled": bool(config.get("allowlist_enabled")),
        "agent_platforms": ["linux", "macos", "windows"],
        "agent_download": "/agent/nyx4r4_agent.py",
    }


# ------------------------------------------------------------------ agent installers
def _safe_server_url(raw: Any, request: Request | None = None) -> str:
    url = str(raw or "").strip()
    if not url and request is not None:
        url = network_settings.load_config().get("server_url") or ""
    if not url and request is not None:
        candidate = str(request.base_url).rstrip("/")
        url = candidate if candidate != "http://testserver" else "http://127.0.0.1:9999"
    url = url.rstrip("/")
    if not URL_RE.fullmatch(url) or len(url) > 300:
        raise ValueError("server_url must be a simple http:// or https:// URL without spaces")
    parts = urlparse(url)
    if (parts.scheme not in ("https", "http") or not parts.hostname or parts.port == 0
            or parts.username is not None or parts.path or parts.params or parts.query or parts.fragment
            or not re.fullmatch(r"https?://[A-Za-z0-9.:_\[\]-]+", url)):
        raise ValueError("Use a server origin without credentials, paths or query strings")
    if parts.scheme == "http" and parts.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("Remote agents require HTTPS")
    return url


def _clean_hostname(value: Any) -> str:
    host = str(value or "").strip()
    if host and not HOST_RE.fullmatch(host):
        raise ValueError("hostname may contain only letters, digits, dot, dash, and underscore")
    return host


def _server_ca_b64() -> str:
    """Return the server TLS certificate (if configured) as base64 for installer trust."""
    cert_path = str(settings.tls_cert or "").strip()
    if not cert_path:
        return ""
    try:
        data = Path(cert_path).read_bytes()
    except OSError:
        return ""
    if not data or len(data) > 65536 or b"-----BEGIN CERTIFICATE-----" not in data:
        return ""
    return base64.b64encode(data).decode("ascii")


def build_installer(platform: str, server_url: str, token: str, hostname: str, mode: str) -> dict[str, str]:
    if platform not in ("linux", "macos", "windows"):
        raise ValueError("platform must be linux, macos, or windows")
    if not TOKEN_RE.fullmatch(token):
        raise ValueError("invalid enrollment token format")
    if mode not in ("static", "dynamic"):
        raise ValueError("mode must be static or dynamic")
    if not URL_RE.fullmatch(server_url):
        raise ValueError("invalid server URL")
    from hashlib import sha256
    digest = sha256((ROOT / "agent" / "nyx4r4_agent.py").read_bytes()).hexdigest()
    ca_b64 = _server_ca_b64()
    if platform in ("linux", "macos"):
        q_url, q_tok = shlex.quote(server_url), shlex.quote(token)
        q_host = shlex.quote(hostname) if hostname else '"$(hostname)"'
        if platform == "linux":
            default_dir = "$HOME/.nyx4r4-agent"
            header = "#!/usr/bin/env bash\n# RAVXOR NYXARA Linux agent installer\n"
        else:
            default_dir = "$HOME/Library/Application Support/NYX4R4-Agent"
            header = "#!/usr/bin/env bash\n# RAVXOR NYXARA macOS agent installer\n"
        script = header + f"""set -euo pipefail
echo "NYXARA by Eftekhar Alam Pranto | [1/3] Checking agent prerequisites"
SERVER_URL={q_url}
ENROLL_TOKEN={q_tok}
HOSTNAME_TARGET={q_host}
MODE={shlex.quote(mode)}
DIR="{default_dir}"
CA_B64={shlex.quote(ca_b64)}
mkdir -p "$DIR"
chmod 700 "$DIR"
umask 077
AGENT="$(mktemp "$DIR/agent.XXXXXX")"
trap 'rm -f "$AGENT"' EXIT
STATE_DIR="$DIR/state"
CA_FILE=""
if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 is required. Install Python 3.9 or newer and run this script again." >&2
  exit 1
fi
if [ -n "$CA_B64" ]; then
  CA_FILE="$DIR/server-ca.pem"
  python3 - "$CA_FILE" "$CA_B64" <<'PY'
import base64, sys
open(sys.argv[1], "wb").write(base64.b64decode(sys.argv[2]))
PY
  chmod 600 "$CA_FILE"
fi
echo "[2/3] Downloading RAVXOR NYXARA agent from $SERVER_URL ..."
if command -v curl >/dev/null 2>&1; then
  if [ -n "$CA_FILE" ]; then
    curl --max-time 60 -fsS --cacert "$CA_FILE" "$SERVER_URL/agent/nyx4r4_agent.py" -o "$AGENT"
  else
    curl --max-time 60 -fsS "$SERVER_URL/agent/nyx4r4_agent.py" -o "$AGENT"
  fi
else
  python3 - "$SERVER_URL/agent/nyx4r4_agent.py" "$AGENT" "$CA_FILE" <<'PY'
import ssl, sys, urllib.request
ctx = None
if sys.argv[3]:
    ctx = ssl.create_default_context()
    ctx.load_verify_locations(cafile=sys.argv[3])
with urllib.request.urlopen(sys.argv[1], timeout=60, context=ctx) as resp, open(sys.argv[2], "wb") as fh:
    fh.write(resp.read())
PY
fi
python3 - "$AGENT" <<'PYVERIFY'
from pathlib import Path
import hashlib, sys
if hashlib.sha256(Path(sys.argv[1]).read_bytes()).hexdigest() != "{digest}":
    sys.exit("Agent digest mismatch. Obtain a fresh installer.")
PYVERIFY
echo "[3/3] Verified agent. Enrolling"
chmod 700 "$AGENT"
mv -f "$AGENT" "$DIR/nyx4r4_agent.py"
trap - EXIT
AGENT="$DIR/nyx4r4_agent.py"
export NYX4R4_HOSTNAME="$HOSTNAME_TARGET"
export NYX4R4_AGENT_STATE="$STATE_DIR"
if [ -n "$CA_FILE" ]; then export NYX4R4_CA_CERT="$CA_FILE"; fi
NYX4R4_ENROLL_TOKEN="$ENROLL_TOKEN" python3 "$AGENT" enroll --url "$SERVER_URL"
if [ "${{1:-}}" = "--enroll-only" ]; then exit 0; fi
nohup env NYX4R4_HOSTNAME="$HOSTNAME_TARGET" NYX4R4_AGENT_STATE="$STATE_DIR" NYX4R4_CA_CERT="${{CA_FILE:-}}" \\
  python3 "$AGENT" run --url "$SERVER_URL" >"$DIR/agent.log" 2>&1 &
echo $! > "$DIR/agent.pid"
echo "RAVXOR NYXARA agent installed for host $HOSTNAME_TARGET (mode $MODE)."
echo "It is running in the background. Log: $DIR/agent.log"
"""
        return {"platform": platform, "filename": f"nyx4r4-agent-install-{platform}.sh", "script": script,
                "command": "bash nyx4r4-agent-install-" + platform + ".sh"}
    # Windows PowerShell installer. The one-time token is single-use and bound to this host.
    ps_url = server_url.replace("'", "''")
    ps_token = token.replace("'", "''")
    hostname = _clean_hostname(hostname)
    ps_host = f"'{hostname}'" if hostname else "$env:COMPUTERNAME"
    ps_ca = ca_b64 or ""
    script = f"""param([switch]$EnrollOnly)
$ErrorActionPreference = "Stop"
# RAVXOR NYXARA Windows agent installer
Write-Host "NYXARA by Eftekhar Alam Pranto | [1/3] Checking agent prerequisites"
$Server = '{ps_url}'
$EnrollToken = '{ps_token}'
$TargetHost = {ps_host}
if (-not $TargetHost) {{ $TargetHost = [Environment]::MachineName }}
$CaB64 = '{ps_ca}'
if ($EnrollOnly) {{
  $Dir = Join-Path $HOME ".nyx4r4-enrollment"
  $Python = (Get-Command python -ErrorAction Stop).Source
}} else {{
  $Principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
  if (-not $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {{ throw "Run from an administrator terminal." }}
  $Root = [Environment]::GetFolderPath("ProgramFiles")
  $Dir = Join-Path $Root "RAVXOR-NYX4R4-Agent"
  function Find-Runtime {{
    foreach ($ver in '314','313','312','311') {{
      $exe = Join-Path $Root ("Python" + $ver + "\\python.exe")
      if (Test-Path $exe -PathType Leaf) {{ return $exe }}
    }}
  }}
  $Python = Find-Runtime
  if (-not $Python -and (Get-Command winget.exe -ErrorAction SilentlyContinue)) {{
    Write-Host "Provisioning system Python 3.12 with Windows Package Manager"
    winget.exe install --exact --id Python.Python.3.12 --source winget --scope machine
    $Python = Find-Runtime
  }}
  if (-not $Python) {{ throw "Install Python 3.12 for all users in Program Files and retry." }}
}}
New-Item -ItemType Directory -Force -Path $Dir | Out-Null
if (-not $EnrollOnly) {{
  & "$env:SystemRoot\\System32\\icacls.exe" $Dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
  if ($LASTEXITCODE -ne 0) {{ throw "Cannot secure agent directory" }}
}}
$Agent = Join-Path $Dir "nyx4r4_agent.py"
$StateDir = Join-Path $Dir "state"
$CaFile = Join-Path $Dir "server-ca.pem"
$CaArg = ""
if ($CaB64 -ne '') {{
  & $Python -c "import base64,sys; open(sys.argv[1],'wb').write(base64.b64decode(sys.argv[2]))" $CaFile $CaB64
  $CaArg = $CaFile
}}
@'
import ssl, sys, urllib.request
ctx = None
if len(sys.argv) > 3 and sys.argv[3]:
    ctx = ssl.create_default_context()
    ctx.load_verify_locations(cafile=sys.argv[3])
with urllib.request.urlopen(sys.argv[1], timeout=60, context=ctx) as resp, open(sys.argv[2], "wb") as fh:
    fh.write(resp.read())
'@ | Set-Content -Encoding ASCII (Join-Path $Dir "download_agent.py")
Write-Host "[2/3] Downloading RAVXOR NYXARA agent from $Server ..."
& $Python (Join-Path $Dir "download_agent.py") "$Server/agent/nyx4r4_agent.py" $Agent $CaArg
if ($LASTEXITCODE -ne 0 -or (Get-FileHash $Agent -Algorithm SHA256).Hash -ne '{digest}') {{ throw "Agent download or digest check failed" }}
Write-Host "[3/3] Verified agent. Enrolling"
$env:NYX4R4_HOSTNAME = $TargetHost
$env:NYX4R4_AGENT_STATE = $StateDir
if ($CaArg -ne '') {{ $env:NYX4R4_CA_CERT = $CaArg }}
$env:NYX4R4_ENROLL_TOKEN = $EnrollToken
try {{ & $Python $Agent enroll --url $Server }} finally {{ Remove-Item Env:NYX4R4_ENROLL_TOKEN }}
if ($LASTEXITCODE -ne 0) {{ throw "Agent enrollment failed" }}
if ($EnrollOnly) {{ exit 0 }}
[Environment]::SetEnvironmentVariable("NYX4R4_HOSTNAME", $TargetHost, "Machine")
[Environment]::SetEnvironmentVariable("NYX4R4_AGENT_STATE", $StateDir, "Machine")
if ($CaArg -ne '') {{ [Environment]::SetEnvironmentVariable("NYX4R4_CA_CERT", $CaArg, "Machine") }}
$Action = New-ScheduledTaskAction -Execute $Python -Argument "`"$Agent`" run --url `"$Server`""
$Trigger = New-ScheduledTaskTrigger -AtStartup
$Settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName "RAVXOR-NYX4R4-Agent" -Action $Action -Trigger $Trigger -Settings $Settings -User "SYSTEM" -RunLevel Highest -Force | Out-Null
Start-ScheduledTask -TaskName "RAVXOR-NYX4R4-Agent"
Write-Host "RAVXOR NYXARA agent installed and started for host $TargetHost."
"""
    return {"platform": "windows", "filename": "Install-NYX4R4-Agent.ps1", "script": script,
            "command": "powershell -ExecutionPolicy Bypass -File .\\Install-NYX4R4-Agent.ps1"}


@router.post("/agents/install")
def create_install_bundle(payload: dict, request: Request) -> dict:
    user = require("manage_agents")(request)
    platform = str(payload.get("platform") or "linux").lower()
    if platform not in ("linux", "macos", "windows"):
        raise HTTPException(status_code=422, detail="platform must be linux, macos, or windows")
    try:
        server_url = _safe_server_url(payload.get("server_url"), request)
        hostname = _clean_hostname(payload.get("hostname"))
        mode = str(payload.get("mode") or network_settings.load_config().get("client_mode") or "dynamic")
        if mode not in ("static", "dynamic"):
            raise ValueError("mode must be static or dynamic")
        ttl = max(60, min(int(payload.get("ttl_seconds", 3600)), 86400))
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    tags = payload.get("tags", [])
    collection = payload.get("collection", "standard")
    if (not isinstance(tags, list) or len(tags) > 12 or
            any(not isinstance(tag, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", tag) for tag in tags)):
        raise HTTPException(status_code=422, detail="Use up to 12 plain asset tags")
    if collection not in ("standard", "inventory", "minimal"):
        raise HTTPException(status_code=422, detail="Unknown collection profile")
    token = new_token(24)
    expires = iso_in(ttl)
    try:
        bundle = build_installer(platform, server_url, token, hostname, mode)
        bundle.update(installer_signing.sign(settings.data_dir / ".installer-keys", bundle["script"]))
    except (OSError, subprocess.SubprocessError) as exc:
        raise HTTPException(status_code=503, detail="Check OpenSSL and installer key permissions") from exc
    db = get_db()
    db.execute(
        "INSERT INTO enrollment_tokens (id, tenant_id, token_hash, site, expires_at, created_by, created_at,"
        " mode, hostname, options_json) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (str(uuid.uuid4()), user["tenant_id"], token_hash(token),
         str(payload.get("site") or "").strip()[:80] or None, expires, user["email"], utcnow(),
         mode, hostname or None, j({"tags": tags, "collection": collection})))
    audit(user["tenant_id"], user["email"], "agent.install_bundle",
          detail={"platform": platform, "mode": mode, "host_bound": bool(hostname), "collection": collection, "tags": tags,
                  "key_sha256": bundle["signing_key_sha256"]})
    return {"ok": True, "expires_at": expires, "mode": mode, "server_url": server_url,
            "hostname": hostname or None, "single_use": True, **bundle}


@public_router.get("/agent/nyx4r4_agent.py")
def agent_download() -> FileResponse:
    path = ROOT / "agent" / "nyx4r4_agent.py"
    if not path.exists():
        raise HTTPException(status_code=404, detail="agent file missing")
    return FileResponse(path, media_type="text/x-python", filename="nyx4r4_agent.py")


# ------------------------------------------------------------------ telemetry
def _meminfo() -> dict[str, int]:
    info: dict[str, int] = {}
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            key, _, rest = line.partition(":")
            parts = rest.split()
            if parts and parts[0].isdigit():
                info[key] = int(parts[0]) * 1024
    except OSError:
        pass
    return info


def _dir_size(path: Path, limit: int = 4000) -> int:
    total = 0
    count = 0
    try:
        for root, _dirs, files in os.walk(path):
            for name in files:
                count += 1
                if count > limit:
                    return total
                try:
                    total += (Path(root) / name).stat().st_size
                except OSError:
                    continue
    except OSError:
        pass
    return total


@router.get("/telemetry")
def telemetry(request: Request) -> dict:
    user = require("read")(request)
    tenant_id = user["tenant_id"]
    db = get_db()
    tenant = db.one("SELECT settings_json FROM tenants WHERE id=?", (tenant_id,)) or {}
    tenant_settings = unj(tenant.get("settings_json"), {}) if tenant else {}
    mem = _meminfo()
    mem_total, mem_avail = mem.get("MemTotal", 0), mem.get("MemAvailable", 0)
    disk = shutil.disk_usage(settings.data_dir)
    try:
        load = list(os.getloadavg())
    except OSError:
        load = None
    try:
        rss_pages = int(Path("/proc/self/statm").read_text().split()[1])
        process_memory = rss_pages * os.sysconf("SC_PAGE_SIZE")
    except (OSError, ValueError, IndexError):
        process_memory = 0
    host_admin = user["role"] == "super_admin"
    hot_items = backups.list_backups(limit=None) if host_admin else []
    cold_dir_raw = str(tenant_settings.get("cold_backup_dir") or os.environ.get("NYX4R4_COLD_BACKUP_DIR") or "").strip()
    if not host_admin:
        cold_dir_raw = ""
    cold_count = 0
    cold_exists = False
    cold_last = None
    if cold_dir_raw and ".." not in Path(cold_dir_raw).parts:
        cold_dir = Path(cold_dir_raw).expanduser()
        cold_exists = cold_dir.is_dir()
        if cold_exists:
            cold_files = sorted(cold_dir.glob("nyx4r4-backup-*.zip"), reverse=True)
            cold_count = len(cold_files)
            cold_last = cold_files[0].name if cold_files else None
    st = db.required("SELECT COUNT(*) c FROM events WHERE tenant_id=? AND source='honeypot'", (tenant_id,)) or {"c": 0}
    ai = ai_runtime.status()
    model = ai.get("configured_model")
    installed = {item["name"] for item in ai.get("models", []) if item.get("name")}
    admin = "admin" in capabilities_for(user["role"])
    return {
        "version": __version__,
        "resources": {
            "cpu_count": os.cpu_count(),
            "load_average": load,
            "memory_total": mem_total, "memory_available": mem_avail,
            "memory_percent": round(100 * (1 - mem_avail / mem_total), 1) if mem_total else None,
            "process_memory_bytes": process_memory,
            "disk_total": disk.total, "disk_used": disk.used, "disk_free": disk.free,
            "disk_percent": round(100 * disk.used / disk.total, 1) if disk.total else 0,
            "database_bytes": settings.db_path.stat().st_size if settings.db_path.exists() else 0,
            "data_dir_bytes": _dir_size(settings.data_dir),
        },
        "storage": {
            "data_dir": str(settings.data_dir) if host_admin else None,
            "retention_days": tenant_settings.get("retention_days", settings.retention_days),
            "events": db.required("SELECT COUNT(*) c FROM events WHERE tenant_id=?", (tenant_id,))["c"],
        },
        "backups": {
            "schedule": tenant_settings.get("backup_schedule") or "Daily at 02:30 (system backup timer); manual on demand",
            "retention_keep": settings.backup_keep,
            "hot": {"location": str(settings.backup_dir) if host_admin else None, "count": len(hot_items),
                    "last": hot_items[0] if admin and hot_items else None,
                    "status": "active" if hot_items else "empty",
                    "note": "Local fast backup on the server for quick restore."},
            "cold": {"location": cold_dir_raw if admin and cold_dir_raw else None, "configured": bool(cold_dir_raw),
                     "exists": cold_exists, "count": cold_count, "last": cold_last if admin else None,
                     "status": "configured" if cold_exists else ("not_configured" if not cold_dir_raw else "missing"),
                     "note": "Copy encrypted backup archives off the server for air-gap or disaster recovery."},
        },
        "ai": {"model": ai.get("configured_model"), "reachable": ai.get("reachable"),
               "model_installed": bool(model and (model in installed or f"{model}:latest" in installed)),
               "endpoint": ai.get("endpoint") if admin else None},
        "honeypot_hits": st["c"],
        "tasks": ["Retention purge", "Artifact drop-folder import", "Session cleanup", "Backup timer 02:30"],
    }


# ------------------------------------------------------------------ honeypot
@router.get("/honeypot")
def honeypot_status(request: Request) -> dict:
    user = require("read")(request)
    tenant_id = user["tenant_id"]
    config = honeypot.get_config(tenant_id)
    return {"config": config, "decoys": honeypot.scenario_decoys(config)[:50],
            "scenarios": honeypot.scenario_catalog(), "hits": honeypot.list_hits(tenant_id),
            "base_path": "/honeypot", "simulate": settings.deployment == "training" and "honeypot" in settings.modules,
            "note": "Built-in HTTP decoy. Every access is logged through the detection pipeline. "
                    "A real hit blocks the source IP and opens a case at once."}


@router.post("/honeypot/simulate")
def honeypot_simulate(payload: dict, request: Request) -> dict:
    if settings.deployment != "training" or "honeypot" not in settings.modules:
        raise HTTPException(403, "Simulation is available only in Training with honeypot enabled")
    user = require("investigate")(request)
    path = str(payload.get("path") or honeypot.DECOYS[0]["path"])[:200]
    result = honeypot.record_hit(user["tenant_id"], path, "GET", "127.0.0.1",
                                 "nyx4r4-honeypot-simulation", simulated=True)
    audit(user["tenant_id"], user["email"], "honeypot.simulate", target=path,
          detail={"alert_id": result.get("alert_id")})
    return {"ok": True, **result}


@public_router.get("/honeypot")
@public_router.post("/honeypot")
@public_router.get("/honeypot/{path:path}")
@public_router.post("/honeypot/{path:path}")
async def honeypot_entry(request: Request, path: str = "") -> HTMLResponse:
    db = get_db()
    tenant = db.one("SELECT id FROM tenants ORDER BY created_at LIMIT 1")
    submitted: dict[str, Any] = {}
    client_ip = request.client.host if request.client else "unknown"
    if request.method == "POST":
        try:
            body = await request.body()
            if body and len(body) <= 65536:
                ctype = request.headers.get("content-type", "").lower()
                text = body.decode("utf-8", "ignore")
                if "application/x-www-form-urlencoded" in ctype:
                    from urllib.parse import parse_qs
                    parsed_form = parse_qs(text, max_num_fields=50, keep_blank_values=False)
                    submitted = {k[:60]: (v[:1] if v else [""])[0][:200] for k, v in parsed_form.items()}
                else:
                    data = json.loads(text or "{}")
                    if isinstance(data, dict):
                        submitted = data
        except Exception:
            submitted = {}
    if tenant and honeypot.allow_hit(client_ip):
        try:
            config = honeypot.get_config(tenant["id"])
            if config.get("enabled", True):
                honeypot.record_hit(tenant["id"], path or "", request.method,
                                    client_ip, request.headers.get("user-agent", ""), submitted)
        except Exception:
            pass
    decoy = None
    if tenant:
        try:
            decoy = honeypot.match_decoy(path or "", honeypot.scenario_decoys(honeypot.get_config(tenant["id"])))
        except Exception:
            decoy = honeypot.match_decoy(path or "")
    else:
        decoy = honeypot.match_decoy(path or "")
    return HTMLResponse(honeypot.decoy_page(decoy), status_code=200)


# ------------------------------------------------------------------ network flows
@router.post("/network/flows")
def network_flows(payload: dict, request: Request) -> dict:
    user = require("investigate")(request)
    flows = payload.get("flows")
    try:
        result = network_monitor.analyze(user["tenant_id"], flows, actor=user["email"],
                                        ingest=payload.get("ingest", True) is not False)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    audit(user["tenant_id"], user["email"], "network.flows.analyze",
          detail={"flows": result["flows_analyzed"], "findings": len(result["findings"])})
    return result


# ------------------------------------------------------------------ DLP host policies
def _validate_file_types(value: Any) -> list[str]:
    if not isinstance(value, list) or not value:
        raise ValueError("file_types must be a non-empty list such as [\".pdf\", \".xlsx\"]")
    clean: list[str] = []
    for raw in value[:50]:
        text = str(raw).strip().lower()[:40]
        if not text:
            continue
        if not re.fullmatch(r"[a-z0-9.*_\-]{1,40}", text):
            raise ValueError(f"invalid file type pattern: {raw!r}")
        if not text.startswith(".") and not text.startswith("*"):
            text = "." + text
        if text not in clean:
            clean.append(text)
    if not clean:
        raise ValueError("file_types must contain at least one pattern")
    return clean


@router.get("/dlp/policies")
def dlp_policies(request: Request) -> dict:
    user = require("read")(request)
    policies = _get_setting(user["tenant_id"], "dlp_host_policies", [])
    return {"policies": policies if isinstance(policies, list) else [],
            "note": "Per-host DLP policies define which file types are monitored on each host."}


@router.put("/dlp/policies")
def save_dlp_policy(payload: dict, request: Request) -> dict:
    user = require("admin")(request)
    host = str(payload.get("host") or "").strip()
    if host != "*" and not HOST_RE.fullmatch(host):
        raise HTTPException(status_code=422, detail="host must be a hostname or * for the default policy")
    try:
        file_types = _validate_file_types(payload.get("file_types"))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    action = str(payload.get("action") or "alert").lower()
    if action not in ("alert", "block", "log"):
        raise HTTPException(status_code=422, detail="action must be alert, block, or log")
    name = str(payload.get("name") or f"DLP policy for {host}").strip()[:120]
    enabled_raw = payload.get("enabled", True)
    if not isinstance(enabled_raw, bool):
        raise HTTPException(status_code=422, detail="enabled must be true or false")
    enabled = enabled_raw
    policies = _get_setting(user["tenant_id"], "dlp_host_policies", [])
    policies = [p for p in policies if isinstance(p, dict) and p.get("host") != host] if isinstance(policies, list) else []
    policies.append({"id": str(uuid.uuid4()), "host": host, "name": name, "file_types": file_types,
                     "action": action, "enabled": enabled, "updated_at": utcnow(),
                     "updated_by": user["email"]})
    _set_setting(user["tenant_id"], "dlp_host_policies", policies)
    audit(user["tenant_id"], user["email"], "dlp.policy.set", target=host,
          detail={"file_types": file_types, "action": action, "enabled": enabled})
    return {"ok": True, "policies": policies}


@router.delete("/dlp/policies/{host}")
def delete_dlp_policy(host: str, request: Request) -> dict:
    user = require("admin")(request)
    policies = _get_setting(user["tenant_id"], "dlp_host_policies", [])
    remaining = [p for p in policies if isinstance(p, dict) and p.get("host") != host] if isinstance(policies, list) else []
    if len(remaining) == len(policies if isinstance(policies, list) else []):
        raise HTTPException(status_code=404, detail="DLP policy not found")
    _set_setting(user["tenant_id"], "dlp_host_policies", remaining)
    audit(user["tenant_id"], user["email"], "dlp.policy.delete", target=host)
    return {"ok": True, "policies": remaining}


# ------------------------------------------------------------------ threat intelligence providers
TI_PROVIDERS: list[dict[str, Any]] = [
    {"id": "feodo", "name": "Feodo Tracker", "kind": "Botnet IP list", "requires_key": False,
     "feed_url": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "enabled": False},
    {"id": "emerging", "name": "Emerging Threats", "kind": "Compromised IP list", "requires_key": False,
     "feed_url": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", "enabled": False},
    {"id": "openphish", "name": "OpenPhish", "kind": "Phishing URL list", "requires_key": False,
     "feed_url": "https://openphish.com/feed.txt", "enabled": False},
    {"id": "urlhaus", "name": "URLhaus (abuse.ch)", "kind": "Malware URL feed", "requires_key": False,
     "feed_url": "https://urlhaus.abuse.ch/downloads/csv_recent/", "enabled": False},
    {"id": "otx", "name": "AlienVault OTX", "kind": "IP, domain, hash pulses", "requires_key": True,
     "feed_url": "https://otx.alienvault.com/api/v1/indicators/export", "enabled": False},
    {"id": "abuseipdb", "name": "AbuseIPDB", "kind": "IP reputation", "requires_key": True,
     "feed_url": "https://api.abuseipdb.com/api/v2/blacklist", "enabled": False},
    {"id": "misp", "name": "MISP (self-hosted)", "kind": "MISP attributes / events", "requires_key": True,
     "feed_url": "", "enabled": False},
    {"id": "custom", "name": "Custom STIX/CSV feed", "kind": "CSV: ioc_type,value,confidence,source",
     "requires_key": False, "feed_url": "", "enabled": False},
]


def _ti_config(tenant_id: str) -> dict[str, Any]:
    stored = _get_setting(tenant_id, "ti_config", {})
    if not isinstance(stored, dict):
        stored = {}
    providers = {p["id"]: {"id": p["id"], "name": p["name"], "kind": p["kind"],
                           "requires_key": p["requires_key"], "feed_url": p["feed_url"],
                           "enabled": False, "api_key_set": False, "last_sync": None}
                 for p in TI_PROVIDERS}
    saved = stored["providers"] if isinstance(stored.get("providers"), dict) else {}
    for pid, row in saved.items():
        if pid in providers and isinstance(row, dict):
            providers[pid]["enabled"] = bool(row.get("enabled"))
            providers[pid]["api_key_set"] = bool(row.get("api_key"))
            providers[pid]["feed_url"] = str(row.get("feed_url") or providers[pid]["feed_url"])[:500]
            providers[pid]["last_sync"] = row.get("last_sync")
    return {"airgap_mode": bool(stored.get("airgap_mode", True)),
            "providers": list(providers.values())}


def _safe_feed_url(url: str) -> str:
    url = str(url or "").strip()
    if len(url) > 500 or any(ord(ch) < 33 for ch in url):
        raise ValueError("feed_url must be a single-line URL under 500 characters")
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("feed_url must be an http:// or https:// URL")
    if parsed.username or parsed.password:
        raise ValueError("feed_url must not contain credentials")
    host = parsed.hostname.lower().rstrip(".")
    if host in ("localhost",) or host.endswith(".local") or host.endswith(".internal"):
        raise ValueError("feed_url must use a public host")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and not ip.is_global:
        raise ValueError("feed_url must use a public host")
    return url


def _resolve_public_host(host: str) -> None:
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError("feed_url host cannot be resolved") from exc
    if not infos:
        raise ValueError("feed_url host cannot be resolved")
    for info in infos:
        address = str(info[4][0]).split("%", 1)[0]
        try:
            ip = ipaddress.ip_address(address)
        except ValueError as exc:
            raise ValueError("feed_url host resolved to an invalid address") from exc
        if not ip.is_global:
            raise ValueError("feed_url host must resolve only to public addresses")


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    max_redirections = 3

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        try:
            _safe_feed_url(newurl)
            _resolve_public_host(urlparse(newurl).hostname or "")
        except ValueError as exc:
            raise urllib.error.HTTPError(newurl, code, str(exc), headers, fp) from exc
        return super().redirect_request(req, fp, code, msg, headers, newurl)


@router.get("/threat-intel/providers")
def ti_providers(request: Request) -> dict:
    user = require("read")(request)
    config = _ti_config(user["tenant_id"])
    config["note"] = ("API integration is disabled by default for air-gapped deployments. Turn off air-gap mode "
                      "and enable providers before syncing.")
    return config


@router.patch("/threat-intel/providers")
def update_ti_providers(payload: dict, request: Request) -> dict:
    user = require("admin")(request)
    current = _get_setting(user["tenant_id"], "ti_config", {})
    stored = current if isinstance(current, dict) else {}
    if "airgap_mode" in payload:
        if not isinstance(payload["airgap_mode"], bool):
            raise HTTPException(status_code=422, detail="airgap_mode must be true or false")
        stored["airgap_mode"] = payload["airgap_mode"]
    providers = stored["providers"] if isinstance(stored.get("providers"), dict) else {}
    updates = payload.get("providers")
    if updates is not None:
        if not isinstance(updates, dict):
            raise HTTPException(status_code=422, detail="providers must be an object keyed by provider id")
        for pid, update in updates.items():
            if pid not in {p["id"] for p in TI_PROVIDERS} or not isinstance(update, dict):
                raise HTTPException(status_code=422, detail=f"unknown provider '{pid}'")
            row = providers[pid] if isinstance(providers.get(pid), dict) else {}
            if "enabled" in update:
                if not isinstance(update["enabled"], bool):
                    raise HTTPException(status_code=422, detail="enabled must be true or false")
                row["enabled"] = update["enabled"]
            if "api_key" in update:
                row["api_key"] = str(update["api_key"] or "")[:300]
            if "feed_url" in update:
                try:
                    row["feed_url"] = _safe_feed_url(update["feed_url"]) if update["feed_url"] else ""
                except ValueError as exc:
                    raise HTTPException(status_code=422, detail=str(exc))
            providers[pid] = row
    stored["providers"] = providers
    if stored.get("airgap_mode", True) and any(isinstance(r, dict) and r.get("enabled") for r in providers.values()):
        raise HTTPException(status_code=422, detail="air-gap mode is on; disable it before enabling providers")
    _set_setting(user["tenant_id"], "ti_config", stored)
    audit(user["tenant_id"], user["email"], "ti.config.update",
          detail={"airgap_mode": stored.get("airgap_mode", True),
                  "enabled": [k for k, v in providers.items() if isinstance(v, dict) and v.get("enabled")]})
    return {"ok": True, **_ti_config(user["tenant_id"])}


@router.post("/threat-intel/providers/{provider_id}/sync")
def sync_ti_provider(provider_id: str, request: Request) -> dict:
    user = require("admin")(request)
    config = _ti_config(user["tenant_id"])
    if settings.offline or config["airgap_mode"]:
        raise HTTPException(status_code=409, detail="air-gap mode is enabled; external API access is disabled")
    provider = next((p for p in config["providers"] if p["id"] == provider_id), None)
    if not provider:
        raise HTTPException(status_code=404, detail="provider not found")
    if not provider["enabled"]:
        raise HTTPException(status_code=409, detail="provider is not enabled")
    if provider["requires_key"] and not provider["api_key_set"] and provider_id != "misp":
        raise HTTPException(status_code=422, detail="configure an API key for this provider first")
    url = provider.get("feed_url") or ""
    try:
        _safe_feed_url(url)
        _resolve_public_host(urlparse(url).hostname or "")
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    stored_cfg = _get_setting(user["tenant_id"], "ti_config", {})
    saved_row = {}
    if isinstance(stored_cfg, dict) and isinstance(stored_cfg.get("providers"), dict):
        candidate = stored_cfg["providers"].get(provider_id)
        if isinstance(candidate, dict):
            saved_row = candidate
    api_key = str(saved_row.get("api_key") or "")
    headers = {"User-Agent": "RAVXOR-NYXARA/1.0", "Accept": "text/csv,application/json"}
    if api_key:
        if provider_id == "otx":
            headers["X-OTX-API-KEY"] = api_key
        elif provider_id == "abuseipdb":
            headers["Key"] = api_key
        elif provider_id == "misp":
            headers["Authorization"] = api_key
        else:
            headers["Authorization"] = "Bearer " + api_key
    req = urllib.request.Request(url, headers=headers)
    opener = urllib.request.build_opener(_SafeRedirectHandler())
    try:
        with opener.open(req, timeout=8) as resp:  # noqa: S310 - URL is validated public http(s)
            raw = resp.read(2 * 1024 * 1024).decode("utf-8", "ignore")
    except urllib.error.HTTPError as exc:
        detail = str(exc.reason or exc)[:160]
        raise HTTPException(status_code=502, detail=f"provider fetch failed: {detail}")
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"provider fetch failed: {str(exc)[:160]}")
    items: list[dict[str, Any]] = []
    lines_seen = 0
    for line in raw.splitlines():
        lines_seen += 1
        if lines_seen > 50000:
            break
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        try:
            parts = next(csv.reader([line]))
        except csv.Error:
            continue
        if provider_id in ("feodo", "emerging"):
            import ipaddress
            try:
                parts = ["ip", str(ipaddress.ip_address(line.strip()))]
            except ValueError:
                continue
        elif provider_id == "openphish":
            if not re.fullmatch(r"https?://[^\s]{1,500}", line.strip()):
                continue
            parts = ["url", line.strip()]
        elif provider_id == "urlhaus" and len(parts) > 2 and parts[2].startswith(("http://", "https://")):
            parts = ["url", parts[2]]
        if len(parts) >= 2:
            kind = parts[0].strip().lower()
            value = parts[1].strip()
            if kind in ("ip", "domain", "url", "sha256", "md5", "email", "filename") and value:
                items.append({"ioc_type": kind, "value": value[:512], "confidence": 0.6,
                              "source": provider_id, "tags": ["ti", provider_id]})
        if len(items) >= 1000:
            break
    db = get_db()
    imported = 0
    for item in items:
        if db.one("SELECT id FROM indicators WHERE tenant_id=? AND ioc_type=? AND value=?",
                  (user["tenant_id"], item["ioc_type"], item["value"])):
            continue
        db.execute("INSERT INTO indicators (id, tenant_id, ioc_type, value, confidence, source, tags_json,"
                   " expires_at, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                   (str(uuid.uuid4()), user["tenant_id"], item["ioc_type"], item["value"], item["confidence"],
                    item["source"], j(item["tags"]), None, utcnow()))
        imported += 1
    stored = _get_setting(user["tenant_id"], "ti_config", {})
    if isinstance(stored, dict) and isinstance(stored.get("providers"), dict):
        row = stored["providers"].get(provider_id)
        if isinstance(row, dict):
            row["last_sync"] = utcnow()
            _set_setting(user["tenant_id"], "ti_config", stored)
    audit(user["tenant_id"], user["email"], "ti.sync", target=provider_id, detail={"imported": imported})
    return {"ok": True, "provider": provider_id, "imported": imported, "skipped": max(0, len(items) - imported)}


# ------------------------------------------------------------------ AI hunting & playbook generation
@router.post("/ai/hunt")
def ai_hunt(payload: dict, request: Request) -> dict:
    user = require("investigate")(request)
    tenant_id = user["tenant_id"]
    db = get_db()
    alerts = db.query(
        "SELECT id, title, severity, risk_score, status, rule_key, entity_json, attack_json, last_seen"
        " FROM alerts WHERE tenant_id=? AND status IN ('new','triaged','investigating')"
        " ORDER BY risk_score DESC LIMIT 15", (tenant_id,))
    for a in alerts:
        a["entity"] = unj(a.pop("entity_json"), {})
        a["attack"] = unj(a.pop("attack_json"), [])
    events = db.query(
        "SELECT event_type, source, ts, normalized_json FROM events WHERE tenant_id=? ORDER BY id DESC LIMIT 20",
        (tenant_id,))
    context: dict = {"alerts": alerts, "recent_events": [{"event_type": e["event_type"], "source": e["source"],
                                                    "ts": e["ts"]} for e in events]}
    if payload.get("focus"):
        context["focus"] = str(payload["focus"])[:300]
    result = ai_runtime.run_task("hunt", {"context": context}, model=str(payload.get("model") or "") or None)
    gate = guardrail.analyze(str(result.get("content") or ""))
    if gate["verdict"] == "block":
        try:
            from .pipeline import ingest_event
            ingest_event(tenant_id, "ai-guardrail", {
                "event_type": "ai_guardrail_violation", "source": "ai-guardrail",
                "data": {"hostname": "threat-hunter", "username": user["email"], "verdict": gate["verdict"],
                         "risk": gate["risk"], "reasons": gate["reasons"], "tool": "ai_hunt"}},
                actor=f"ai:{user['email']}")
        except Exception:
            pass
    audit(tenant_id, user["email"], "ai.hunt", detail={"alerts_considered": len(alerts),
                                                       "fallback": bool(result.get("fallback"))})
    return {**result, "guardrail": gate, "alerts_considered": len(alerts),
            "disclaimer": "AI output is a suggestion. Verify every finding. It cannot run actions."}


@router.post("/playbooks/generate")
def generate_playbook(payload: dict, request: Request) -> dict:
    user = require("respond")(request)
    tenant_id = user["tenant_id"]
    db = get_db()
    pattern: dict[str, Any] = {}
    alert_id = payload.get("alert_id")
    if isinstance(alert_id, str) and alert_id:
        alert = db.one("SELECT * FROM alerts WHERE tenant_id=? AND id=?", (tenant_id, alert_id))
        if not alert:
            raise HTTPException(status_code=404, detail="alert not found")
        pattern = {"title": alert["title"], "severity": alert["severity"], "rule_key": alert["rule_key"],
                   "attack": unj(alert["attack_json"], []), "entity": unj(alert["entity_json"], {}),
                   "explanation": str(alert["explanation"])[:500]}
    rule_key = str(payload.get("rule_key") or "").strip()
    if rule_key and not pattern:
        row = db.one("SELECT rule_key, name, level, attack_json, yaml FROM rules WHERE tenant_id=? AND rule_key=?",
                     (tenant_id, rule_key))
        if not row:
            raise HTTPException(status_code=404, detail="rule not found")
        pattern = {"rule_key": row["rule_key"], "title": row["name"], "severity": row["level"],
                   "attack": unj(row["attack_json"], [])}
    if not pattern:
        raise HTTPException(status_code=422, detail="provide alert_id or rule_key")
    result = ai_runtime.run_task("generate_playbook", {"pattern": pattern},
                                 model=str(payload.get("model") or "") or None)
    content = str(result.get("content") or "")
    import yaml as _yaml
    m = re.search(r"```(?:yaml)?\s*(.*?)```", content, re.DOTALL | re.IGNORECASE)
    if m:
        content = m.group(1).strip()
    try:
        pb = parse_playbook(content)
    except (PlaybookError, _yaml.YAMLError) as exc:
        raise HTTPException(status_code=422, detail=f"generated playbook is not valid: {exc}")
    save = bool(payload.get("save", False))
    if save:
        existing = db.one("SELECT id FROM playbooks WHERE tenant_id=? AND playbook_key=?",
                          (tenant_id, pb["key"]))
        if existing:
            db.execute("UPDATE playbooks SET name=?, yaml=?, version=version+1, updated_at=? WHERE id=?",
                       (pb["name"], content, utcnow(), existing["id"]))
        else:
            db.execute(
                "INSERT INTO playbooks (id, tenant_id, playbook_key, name, yaml, version, status, created_by,"
                " created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (str(uuid.uuid4()), tenant_id, pb["key"], pb["name"], content, int(pb.get("version", 1)),
                 "active", user["email"], utcnow(), utcnow()))
        audit(tenant_id, user["email"], "playbook.import", target=pb["key"],
              detail={"source": "ai_generated", "saved": True})
    return {"ok": True, "key": pb["key"], "name": pb["name"], "yaml": content,
            "saved": save, "fallback": bool(result.get("fallback")), "model": result.get("model"),
            "guardrail": guardrail.analyze(content)}


# ------------------------------------------------------------------ alert take action
@router.post("/alerts/{alert_id}/take-action")
def alert_take_action(alert_id: str, payload: dict, request: Request) -> dict:
    user = require("respond")(request)
    tenant_id = user["tenant_id"]
    action = str(payload.get("action") or "").strip().lower()
    if action not in ("isolate_host", "block_ip", "open_case", "assign_to_me"):
        raise HTTPException(status_code=422, detail="action must be isolate_host, block_ip, open_case, or assign_to_me")
    db = get_db()
    if action == "assign_to_me":
        from .routes_ops import claim_for_investigator
        claim_for_investigator(alert_id, user)
        return {"ok": True, "action": action, "alert_id": alert_id, "detail": "Alert assigned to you."}
    with db.tx() as conn:
        conn.execute("BEGIN IMMEDIATE")
        alert = db.one("SELECT * FROM alerts WHERE tenant_id=? AND id=?", (tenant_id, alert_id))
        if not alert:
            raise HTTPException(status_code=404, detail="alert not found")
        result: dict[str, Any] = {"ok": True, "action": action, "alert_id": alert_id}
        if action in ("isolate_host", "block_ip"):
            raise HTTPException(409, "Use an approval-gated SOAR playbook for containment.")
        if action == "open_case":
            inc_id = str(uuid.uuid4())
            case_no = next_case_no(db, tenant_id)
            conn.execute(
                "INSERT INTO incidents (id, tenant_id, case_no, title, severity, status, assignee, summary,"
                " created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (inc_id, tenant_id, case_no, alert["title"][:200], alert["severity"], "open", user["email"],
                 f"Opened from alert {alert_id} via Take Action.", utcnow(), utcnow()))
            conn.execute("INSERT OR IGNORE INTO incident_alerts (incident_id, alert_id) VALUES (?,?)",
                       (inc_id, alert_id))
            result.update({"incident_id": inc_id, "case_no": case_no})
            result["detail"] = f"Case {case_no} opened from the alert."
        audit(tenant_id, user["email"], "alert.take_action", target=alert_id,
              detail={"action": action, "detail": result.get("detail", "")}, transaction=conn)
    return result


# ------------------------------------------------------------------ tenant management
@router.patch("/tenants/{tenant_id}")
def update_tenant(tenant_id: str, payload: dict, request: Request) -> dict:
    user = require("manage_tenants")(request)
    with get_db().tx() as conn:
        conn.execute("BEGIN IMMEDIATE")
        tenant = conn.execute("SELECT * FROM tenants WHERE id=?", (tenant_id,)).fetchone()
        if not tenant:
            raise HTTPException(status_code=404, detail="tenant not found")
        name = payload.get("name")
        if name is not None:
            if not isinstance(name, str):
                raise HTTPException(422, "tenant name must be text")
            name = name.strip()
            if len(name) < 2 or len(name) > 80:
                raise HTTPException(status_code=422, detail="tenant name must be 2 to 80 characters")
            conn.execute("UPDATE tenants SET name=? WHERE id=?", (name, tenant_id))
        status = payload.get("status")
        if status is not None:
            if status not in ("active", "suspended"):
                raise HTTPException(status_code=422, detail="status must be active or suspended")
            if tenant_id == user.get("user_tenant", user["tenant_id"]) and status == "suspended":
                raise HTTPException(status_code=422, detail="you cannot suspend your own tenant")
            conn.execute("UPDATE tenants SET status=? WHERE id=?", (status, tenant_id))
        merged = unj(tenant["settings_json"], {})
        if not isinstance(merged, dict):
            merged = {}
        settings_update = payload.get("settings")
        settings_keys: list[str] = []
        if settings_update is not None:
            if not isinstance(settings_update, dict):
                raise HTTPException(status_code=422, detail="settings must be an object")
            allowed = ("api_events_per_minute", "retention_days", "backup_schedule", "cold_backup_dir", "notifications", "ueba_enabled",
                       "ai_proactive_hunting")
            for key, value in settings_update.items():
                if key in allowed:
                    try:
                        merged[key] = validate_tenant_setting(key, value)
                    except ValueError as exc:
                        raise HTTPException(status_code=422, detail=str(exc))
                    settings_keys.append(key)
            if "retention_days" in merged:
                try:
                    merged["retention_days"] = max(1, min(3650, int(merged["retention_days"])))
                except (TypeError, ValueError):
                    raise HTTPException(status_code=422, detail="retention_days must be a number between 1 and 3650")
            conn.execute("UPDATE tenants SET settings_json=? WHERE id=?", (j(merged), tenant_id))
        audit(user["tenant_id"], user["email"], "tenant.update", target=tenant_id,
              detail={"name": name, "status": status, "settings_keys": settings_keys}, transaction=conn)
        return {"ok": True}
