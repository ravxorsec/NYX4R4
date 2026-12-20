"""Zero-trust decisions, layered defense, asset inventory, and exposure checks.

This module holds the deterministic security logic for:

* zero-trust evaluation (never trust, verify context, deny by default)
* OSI layer mapping and coverage
* IDS/IPS signature checks with optional blocking
* email threat checks with sender/domain blocking
* payment gateway and ERP event monitoring
* asset inventory for servers, network devices, IoT, mobile, and others
* employee OSINT exposure checks, social account monitoring, dark web and
  breach lookups (local indicators plus optional provider API keys)

Every automatic action is recorded in ``defense_actions`` and in the audit chain.
"""
from __future__ import annotations

import ipaddress
import math
import os
import re
import socket
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote, urlparse

from .db import get_db, j, unj
from .security import audit, utcnow

HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,119}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$")
PHONE_RE = re.compile(r"^\+?[0-9][0-9 -]{6,18}[0-9]$")
HANDLE_RE = re.compile(r"^[A-Za-z0-9_.@-]{1,120}$")
CRITICALITIES = ("informational", "low", "medium", "high", "critical")

# ------------------------------------------------------------------ catalogs
ASSET_TYPES: dict[str, dict[str, Any]] = {
    "workstation": {"label": "Workstation", "agent": True,
                    "guide": "Install the NYXARA agent. Add the host IP and site. Tag the zone (lan, dmz, internet)."},
    "server": {"label": "Server", "agent": True,
               "guide": "Install the agent. Set criticality and tags for exposed services. Add the public IP if any."},
    "network_device": {"label": "Network device (router / switch / firewall / AP)", "agent": False,
                       "guide": "Add the management IP and hostname. Enable syslog or NetFlow export to the "
                                "collector, then send flow records to /api/network/flows or syslog to /api/ingest "
                                "with event_type network_flow. No agent is installed on most network devices."},
    "iot": {"label": "IoT device (sensor / camera / smart device)", "agent": False,
            "guide": "Add the hostname, IP, and site. Put IoT devices on a separate VLAN and tag the asset iot. "
                     "Send DHCP, ARP, or gateway logs to /api/ingest. Use the flow endpoint for traffic checks."},
    "mobile": {"label": "Mobile device (Android / iPhone / iPad)", "agent": False,
               "guide": "Add the employee, platform (android or ios), and device name. Send MDM or EMM audit events "
                        "to /api/ingest with event_type mobile_event. Keep the device on a managed profile. "
                        "Full device control needs an MDM connector; NYXARA monitors the events you send."},
    "camera": {"label": "IP camera / NVR", "agent": False,
               "guide": "Add the management IP. Tag the asset iot. Isolate on a camera VLAN and forward gateway "
                        "flow records to /api/network/flows."},
    "printer": {"label": "Printer / MFP", "agent": False,
                "guide": "Add the IP and hostname. Send print spooler or syslog events to /api/ingest. Keep the "
                         "device off the internet."},
    "plc": {"label": "PLC / OT controller", "agent": False,
            "guide": "Add the IP and site. Place on an OT segment. Forward firewall and sensor logs only; do not "
                     "install agents on OT controllers."},
    "payment_gateway": {"label": "Payment gateway / merchant", "agent": False,
                        "guide": "Choose a payment provider in Integrations, set the API key, and send payment "
                                 "events to /api/integrations/<provider>/events with an ingest API key."},
    "erp": {"label": "ERP system", "agent": False,
            "guide": "Choose an ERP provider in Integrations and forward audit or export events to "
                     "/api/integrations/<provider>/events. Set the asset hostname to the ERP host."},
    "cloud": {"label": "Cloud account / workload", "agent": False,
              "guide": "Send cloud trail and audit logs to /api/ingest. Add the account or hostname as an asset."},
    "other": {"label": "Other asset", "agent": False,
              "guide": "Describe the asset in the hostname and tags. Send its logs to /api/ingest."},
}
ASSET_ALIASES = {
    "android": "mobile", "ios": "mobile", "iphone": "mobile", "ipad": "mobile", "tablet": "mobile",
    "router": "network_device", "switch": "network_device", "firewall": "network_device",
    "access_point": "network_device", "network": "network_device", "sensor": "iot", "smart_device": "iot",
    "nvr": "camera", "mfp": "printer", "ot": "plc", "industrial": "plc", "payment": "payment_gateway",
    "laptop": "workstation", "desktop": "workstation", "pc": "workstation",
}

OSI_LAYERS: dict[int, dict[str, Any]] = {
    1: {"name": "Physical", "controls": ["Asset inventory", "Honeypot decoy exposure", "Device tamper events"],
        "keywords": ("physical", "tamper", "usb", "power")},
    2: {"name": "Data link", "controls": ["MAC/ARP anomaly events", "IoT VLAN asset tags", "Switch port logs"],
        "keywords": ("arp", "mac", "l2", "vlan", "switch", "neighbor")},
    3: {"name": "Network", "controls": ["Flow monitor", "IDS/IPS signatures", "IP blocklist", "Zero-trust deny"],
        "keywords": ("flow", "network", "firewall", "routing", "icmp", "scan", "port_scan", "ids")},
    4: {"name": "Transport", "controls": ["Port scan checks", "TLS certificate monitoring", "Connection logs"],
        "keywords": ("tcp", "udp", "transport", "syn", "connection")},
    5: {"name": "Session", "controls": ["Session expiry", "MFA challenges", "Agent enrollment tokens"],
        "keywords": ("session", "auth", "login", "mfa", "enroll", "tls_handshake")},
    6: {"name": "Presentation", "controls": ["Certificate trust", "CA install guide", "Encoding checks"],
        "keywords": ("tls", "cert", "certificate", "dns", "encrypt", "encoding", "file", "fim")},
    7: {"name": "Application", "controls": ["Detection rules", "Honeypot", "Email checks", "Payment/ERP checks",
                                            "DLP", "AI guardrail", "OSINT exposure"],
        "keywords": ("honeypot", "http", "email", "payment", "erp", "process", "ai", "mcp", "web", "dlp",
                     "exposure", "darkweb", "breach", "social", "zero_trust")},
}

DEFAULT_CONFIG: dict[str, Any] = {
    "zero_trust": {"enabled": True, "default_deny": True, "require_posture": True,
                   "auto_isolate_critical": True},
    "honeypot": {"enabled": True, "block_ip": True, "open_case": True, "immediate_action": True},
    "ids_ips": {"enabled": True, "mode": "detect"},
    "email": {"enabled": True, "mode": "detect", "block_sender": True},
    "osi": {"enabled": True},
    "asset_monitoring": {"enabled": True, "stale_hours": 24},
    "osint": {"enabled": True, "online_lookup": True},
}

INTEGRATIONS: dict[str, dict[str, Any]] = {
    # Payment gateways
    "bkash": {"name": "bKash", "category": "payment", "requires_key": True,
              "setup": "Create a merchant or partner API credential in the bKash developer portal."},
    "nagad": {"name": "Nagad", "category": "payment", "requires_key": True,
              "setup": "Request merchant API access from Nagad and store the key here."},
    "rocket": {"name": "Rocket (DBBL)", "category": "payment", "requires_key": True,
               "setup": "Use the DBBL merchant integration key."},
    "sslcommerz": {"name": "SSLCOMMERZ", "category": "payment", "requires_key": True,
                   "setup": "Use the store password or API key from the SSLCOMMERZ merchant panel."},
    "stripe": {"name": "Stripe", "category": "payment", "requires_key": True,
               "setup": "Use a restricted live or test API key from the Stripe dashboard."},
    "paypal": {"name": "PayPal", "category": "payment", "requires_key": True,
               "setup": "Use the REST app client ID and secret."},
    "adyen": {"name": "Adyen", "category": "payment", "requires_key": True,
              "setup": "Use the Adyen merchant API key."},
    "custom_payment": {"name": "Custom payment webhook", "category": "payment", "requires_key": False,
                       "setup": "Send signed payment events to /api/integrations/custom_payment/events."},
    # ERP
    "erpnext": {"name": "ERPNext / Frappe", "category": "erp", "requires_key": True,
                "setup": "Create an API key and secret for a read-only monitoring user."},
    "odoo": {"name": "Odoo", "category": "erp", "requires_key": True,
             "setup": "Create an API key for a monitoring user and forward audit events."},
    "sap": {"name": "SAP", "category": "erp", "requires_key": True,
            "setup": "Use a read-only RFC or OData monitoring account. Forward security audit logs."},
    "oracle_erp": {"name": "Oracle ERP", "category": "erp", "requires_key": True,
                   "setup": "Use an integration user with read access to audit tables."},
    "tally": {"name": "Tally", "category": "erp", "requires_key": False,
              "setup": "Forward Tally audit or voucher events to the webhook."},
    "custom_erp": {"name": "Custom ERP webhook", "category": "erp", "requires_key": False,
                   "setup": "Send ERP audit and export events to /api/integrations/custom_erp/events."},
    # Breach and dark web providers (API key needed for live lookups)
    "hibp": {"name": "Have I Been Pwned", "category": "darkweb", "requires_key": True,
             "setup": "Buy an API key at haveibeenpwned.com and paste it here. Without a key, local breach "
                      "records still work."},
    "dehashed": {"name": "DeHashed", "category": "darkweb", "requires_key": True,
                 "setup": "Add the DeHashed API key to run breach lookups."},
    "leakcheck": {"name": "LeakCheck", "category": "darkweb", "requires_key": True,
                  "setup": "Add the LeakCheck API key to run breach lookups."},
    "intelx": {"name": "Intelligence X", "category": "darkweb", "requires_key": True,
               "setup": "Add the Intelligence X API key for dark web and paste site checks."},
    # Social media providers (API access needed for reliable checks)
    "x_api": {"name": "X (Twitter) API", "category": "social", "requires_key": True,
              "setup": "Apply for API access in the X developer portal and store the bearer token."},
    "meta_graph": {"name": "Meta Graph API (Facebook / Instagram)", "category": "social", "requires_key": True,
                   "setup": "Use a Meta app token with public profile access. Most personal profiles stay private."},
    "linkedin_api": {"name": "LinkedIn API", "category": "social", "requires_key": True,
                     "setup": "LinkedIn partner API access is required for profile data."},
    "tiktok_api": {"name": "TikTok API", "category": "social", "requires_key": True,
                   "setup": "Use an approved TikTok developer app."},
    "youtube_api": {"name": "YouTube Data API", "category": "social", "requires_key": True,
                    "setup": "Create a YouTube Data API key in Google Cloud."},
    "github_api": {"name": "GitHub API", "category": "social", "requires_key": True,
                   "setup": "Use a read-only GitHub token to check public profile and repo exposure."},
    "custom_osint": {"name": "Custom OSINT webhook", "category": "social", "requires_key": False,
                     "setup": "Send OSINT findings to NYXARA with event_type exposure_found."},
}

SOCIAL_PLATFORMS = {
    "x": "X (Twitter)", "facebook": "Facebook", "instagram": "Instagram", "linkedin": "LinkedIn",
    "tiktok": "TikTok", "youtube": "YouTube", "github": "GitHub", "threads": "Threads",
    "snapchat": "Snapchat", "other": "Other",
}

SAFE_BLOCK_IPS = ("127.", "::1", "0.0.0.0")


# ------------------------------------------------------------------ helpers
def _setting(tenant_id: str, key: str, default: Any) -> Any:
    row = get_db().one("SELECT value_json FROM settings WHERE tenant_id=? AND key=?", (tenant_id, key))
    return unj(row["value_json"], default) if row else default


def _save_setting(tenant_id: str, key: str, value: Any) -> None:
    get_db().execute("INSERT OR REPLACE INTO settings (tenant_id, key, value_json, updated_at) VALUES (?,?,?,?)",
                     (tenant_id, key, j(value), utcnow()))


def _text(value: Any, limit: int) -> str:
    return str(value if value is not None else "").strip()[:limit]


def _is_loopback(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_loopback or ipaddress.ip_address(ip).is_unspecified
    except ValueError:
        return True


def get_config(tenant_id: str) -> dict[str, Any]:
    stored = _setting(tenant_id, "defense_config", {})
    if not isinstance(stored, dict):
        stored = {}
    config: dict[str, Any] = {}
    for section, defaults in DEFAULT_CONFIG.items():
        saved = stored[section] if isinstance(stored.get(section), dict) else {}
        config[section] = {**defaults}
        for key, default in defaults.items():
            value = saved.get(key, default)
            if isinstance(default, bool):
                config[section][key] = bool(value) if isinstance(value, bool) else default
            elif isinstance(default, str) and key == "mode":
                config[section][key] = value if value in ("detect", "block") else default
            elif isinstance(default, int) and not isinstance(default, bool):
                try:
                    config[section][key] = max(1, min(168, int(value)))
                except (TypeError, ValueError):
                    config[section][key] = default
    return config


def save_config(tenant_id: str, patch: Any, actor: str) -> dict[str, Any]:
    if not isinstance(patch, dict) or not patch:
        raise ValueError("config patch must be a non-empty object")
    config = get_config(tenant_id)
    for section, values in patch.items():
        if section not in DEFAULT_CONFIG:
            raise ValueError(f"unknown defense config section '{section}'")
        if not isinstance(values, dict):
            raise ValueError(f"section '{section}' must be an object")
        for key, value in values.items():
            if key not in DEFAULT_CONFIG[section]:
                raise ValueError(f"unknown setting '{section}.{key}'")
            default = DEFAULT_CONFIG[section][key]
            if isinstance(default, bool):
                if not isinstance(value, bool):
                    raise ValueError(f"{section}.{key} must be true or false")
            elif key == "mode":
                if value not in ("detect", "block"):
                    raise ValueError(f"{section}.mode must be detect or block")
            elif isinstance(default, int):
                if isinstance(value, bool):
                    raise ValueError(f"{section}.{key} must be a number")
                try:
                    value = int(value)
                except (TypeError, ValueError):
                    raise ValueError(f"{section}.{key} must be a number")
                if not 1 <= value <= 168:
                    raise ValueError(f"{section}.{key} must be between 1 and 168")
            config[section][key] = value
    _save_setting(tenant_id, "defense_config", config)
    audit(tenant_id, actor, "defense.config.update", detail=patch)
    return config


def record_action(tenant_id: str, *, kind: str, action: str, source: str = "", target: str = "",
                  status: str = "done", auto: bool = True, reason: str = "",
                  detail: dict[str, Any] | None = None, actor: str = "defense") -> dict[str, Any]:
    action_id = str(uuid.uuid4())
    detail = detail or {}
    get_db().execute(
        "INSERT INTO defense_actions (id, tenant_id, ts, kind, source, target, action, status, auto, reason,"
        " detail_json) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (action_id, tenant_id, utcnow(), kind[:40], source[:200], target[:200], action[:80], status, 1 if auto else 0,
         reason[:300], j(detail)))
    audit(tenant_id, actor, f"defense.{kind}.{action}", target=target or None,
          detail={"auto": auto, "reason": reason, **detail})
    return {"id": action_id, "kind": kind, "action": action, "target": target, "status": status, "auto": auto}


def list_actions(tenant_id: str, limit: int = 100) -> list[dict[str, Any]]:
    rows = get_db().query(
        "SELECT * FROM defense_actions WHERE tenant_id=? ORDER BY ts DESC LIMIT ?",
        (tenant_id, max(1, min(limit, 500))))
    for row in rows:
        row["detail"] = unj(row.pop("detail_json", "{}"), {})
        row["auto"] = bool(row.get("auto"))
    return rows


def _block_ip(tenant_id: str, raw_ip: Any, *, kind: str, source: str, actor: str = "defense",
              reason: str = "") -> bool:
    ip = _text(raw_ip, 64)
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.is_loopback or addr.is_unspecified:
        return False
    value = str(addr)
    from .operations import protected_target
    if protected_target(tenant_id, value):
        return False
    db = get_db()
    existing = db.one("SELECT id, tags_json, expires_at FROM indicators WHERE tenant_id=? AND ioc_type='ip' AND value=?",
                      (tenant_id, value))
    if existing:
        tags = unj(existing["tags_json"], [])
        tags = tags if isinstance(tags, list) else []
        if "blocked" in tags:
            if not existing["expires_at"] or existing["expires_at"] > utcnow():
                return False
        else:
            tags.append("blocked")
        db.execute("UPDATE indicators SET tags_json=?, expires_at=NULL, confidence=MAX(confidence, 0.9) WHERE id=?",
                   (j(tags), existing["id"]))
    else:
        db.execute("INSERT INTO indicators (id, tenant_id, ioc_type, value, confidence, source, tags_json,"
                   " expires_at, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                   (str(uuid.uuid4()), tenant_id, "ip", value, 0.95, f"auto-block:{kind}",
                    j(["blocked", "automatic", kind]), None, utcnow()))
    record_action(tenant_id, kind=kind, action="block_ip", source=source, target=value, reason=reason or "blocked",
                  detail={"ip": value}, actor=actor)
    return True


def _block_indicator(tenant_id: str, ioc_type: str, value: str, *, kind: str, source: str,
                     reason: str = "") -> bool:
    if not value:
        return False
    db = get_db()
    existing = db.one("SELECT id, tags_json, expires_at FROM indicators WHERE tenant_id=? AND ioc_type=? AND value=?",
                      (tenant_id, ioc_type, value))
    if existing:
        tags = unj(existing["tags_json"], [])
        tags = tags if isinstance(tags, list) else []
        if "blocked" in tags:
            if not existing["expires_at"] or existing["expires_at"] > utcnow():
                return False
        else:
            tags.append("blocked")
        db.execute("UPDATE indicators SET tags_json=?, expires_at=NULL, confidence=MAX(confidence, 0.9) WHERE id=?",
                   (j(tags), existing["id"]))
    else:
        db.execute("INSERT INTO indicators (id, tenant_id, ioc_type, value, confidence, source, tags_json,"
                   " expires_at, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                   (str(uuid.uuid4()), tenant_id, ioc_type, value, 0.9, f"auto-block:{kind}",
                    j(["blocked", "automatic", kind]), None, utcnow()))
        record_action(tenant_id, kind=kind, action=f"block_{ioc_type}", source=source, target=value,
                      reason=reason or "blocked", detail={"ioc_type": ioc_type, "value": value})
        return True
    record_action(tenant_id, kind=kind, action=f"block_{ioc_type}", source=source, target=value,
                  reason=reason or "blocked", detail={"ioc_type": ioc_type, "value": value})
    return True


# Match a complete tag in a JSON array. Expired entries are historical only.
_ACTIVE_BLOCK = (
    " (expires_at IS NULL OR expires_at > ?)"
    " AND EXISTS (SELECT 1 FROM json_each(CASE WHEN json_valid(tags_json) THEN tags_json ELSE '[]' END)"
    " WHERE type='text' AND value='blocked' AND typeof(key)='integer')"
)


def is_blocked_ip(ip: str, tenant_id: str | None = None) -> bool:
    """Only the pre-authentication server middleware uses the shared block list."""
    try:
        addr = ipaddress.ip_address(_text(ip, 64))
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address):
        addr = addr.ipv4_mapped or addr
    if addr.is_loopback or addr.is_unspecified:
        return False
    sql = "SELECT id FROM indicators WHERE ioc_type='ip' AND value=? AND" + _ACTIVE_BLOCK
    params = [str(addr), utcnow()]
    if tenant_id is not None:
        sql += " AND tenant_id=?"
        params.append(tenant_id)
    return bool(get_db().one(sql + " LIMIT 1", params))


# ------------------------------------------------------------------ honeypot auto response
def auto_respond_honeypot(tenant_id: str, hit: dict[str, Any], actor: str = "honeypot") -> dict[str, Any]:
    """Immediate action after a honeypot interaction: block the source, open a case, log it.

    The responder runs inside the request path, so the block is in place before the
    attacker sends the next request. It uses fixed rules and does not wait for a model.
    """
    config = get_config(tenant_id).get("honeypot", {})
    if not config.get("enabled", True):
        return {"enabled": False, "action": "none", "reason": "auto response disabled"}
    from .config import settings
    if settings.deployment == "training" and os.getenv("NYX4R4_DEPLOYMENT") == "training":
        return {"enabled": False, "action": "none", "reason": "training"}
    if hit.get("simulated"):
        return {"enabled": True, "action": "none", "reason": "simulated hit"}
    source_ip = _text(hit.get("source_ip"), 64)
    actions: list[dict[str, Any]] = []
    if config.get("block_ip", True) and source_ip and hit.get("allow_block", True):
        if _block_ip(tenant_id, source_ip, kind="honeypot", source="honeypot",
                     reason="honeypot interaction", actor=actor):
            actions.append({"action": "block_ip", "target": source_ip})
    alert_ids = [a for a in (hit.get("alert_ids") or []) if isinstance(a, str)][:20]
    if config.get("open_case", True) and alert_ids:
        db = get_db()
        title = f"Honeypot interaction from {source_ip or 'unknown source'}"[:200]
        existing = db.one(
            "SELECT id, case_no FROM incidents WHERE tenant_id=? AND title=? AND status IN ('open','investigating')",
            (tenant_id, title))
        if existing:
            for aid in alert_ids:
                db.execute("INSERT OR IGNORE INTO incident_alerts (incident_id, alert_id) VALUES (?,?)",
                           (existing["id"], aid))
            actions.append({"action": "case_linked", "case_no": existing["case_no"], "incident_id": existing["id"]})
        else:
            from .soar import next_case_no
            inc_id = str(uuid.uuid4())
            case_no = next_case_no(db, tenant_id)
            db.execute(
                "INSERT INTO incidents (id, tenant_id, case_no, title, severity, status, assignee, summary,"
                " created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (inc_id, tenant_id, case_no, title, "high", "open", None,
                 f"Opened automatically after a honeypot interaction from {source_ip or 'unknown source'} "
                 f"on path {_text(hit.get('path'), 200)}.", utcnow(), utcnow()))
            for aid in alert_ids:
                db.execute("INSERT OR IGNORE INTO incident_alerts (incident_id, alert_id) VALUES (?,?)",
                           (inc_id, aid))
            db.execute("INSERT INTO timeline (id, tenant_id, incident_id, kind, message, actor, created_at)"
                       " VALUES (?,?,?,?,?,?,?)",
                       (str(uuid.uuid4()), tenant_id, inc_id, "created",
                        "Case opened by the honeypot auto responder", actor, utcnow()))
            actions.append({"action": "open_case", "case_no": case_no, "incident_id": inc_id})
    if not actions:
        actions.append({"action": "monitor", "target": source_ip or "unknown"})
    record_action(tenant_id, kind="honeypot", action="auto_response", source="honeypot",
                  target=source_ip or _text(hit.get("path"), 120), reason="honeypot interaction",
                  detail={"actions": actions, "path": _text(hit.get("path"), 200),
                          "user_agent": _text(hit.get("user_agent"), 200)}, actor=actor)
    return {"enabled": True, "immediate": True, "source_ip": source_ip or None, "actions": actions}


# ------------------------------------------------------------------ zero trust
def evaluate_zero_trust(tenant_id: str, payload: Any, actor: str, *, ingest: bool = True) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("request body must be an object")
    config = get_config(tenant_id)["zero_trust"]
    if not config.get("enabled", True):
        return {"decision": "allow", "trust_score": 100, "factors": ["zero trust is disabled"], "enabled": False}
    host = _text(payload.get("hostname") or payload.get("host"), 120)
    ip = _text(payload.get("ip") or payload.get("src_ip"), 64)
    user = _text(payload.get("user") or payload.get("username"), 120)
    if not host and not ip and not user:
        raise ValueError("provide hostname, ip, or user")
    if ip:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            raise ValueError("ip must be a valid address")
    db = get_db()
    asset = None
    if host:
        asset = db.one("SELECT * FROM assets WHERE tenant_id=? AND hostname=?", (tenant_id, host))
    if not asset and ip:
        asset = db.one("SELECT * FROM assets WHERE tenant_id=? AND ip=?", (tenant_id, ip))
    factors: list[str] = []
    score = 100
    decision = "allow"
    if not asset:
        if config.get("default_deny", True):
            decision, score = "deny", 0
            factors.append("unmanaged asset or identity (default deny)")
        else:
            factors.append("asset is not in the inventory")
            score -= 20
    else:
        tags = unj(asset.get("tags_json"), [])
        tags = tags if isinstance(tags, list) else []
        label = asset.get("hostname") or asset.get("ip") or asset.get("id")
        if "isolated" in tags or "quarantined" in tags:
            decision, score = "deny", 5
            factors.append(f"asset {label} is isolated")
        if "untrusted" in tags:
            score -= 30
            factors.append("asset is tagged untrusted")
        if config.get("require_posture", True):
            agent = db.one("SELECT status FROM agents WHERE tenant_id=? AND hostname=?",
                           (tenant_id, asset.get("hostname") or ""))
            asset_type = asset.get("asset_type") or "workstation"
            needs_agent = bool((ASSET_TYPES.get(asset_type) or {}).get("agent"))
            if needs_agent:
                if not agent:
                    score -= 25
                    factors.append("no agent enrollment record")
                elif agent.get("status") not in ("active", "enrolled"):
                    score -= 20
                    factors.append(f"agent status is {agent.get('status')}")
            elif asset_type not in ("network_device", "iot", "mobile", "camera", "printer", "plc", "erp",
                                    "payment_gateway", "cloud", "other"):
                score -= 10
                factors.append("no managed posture source")
            else:
                factors.append(f"agentless asset type '{asset_type}' uses network posture")
    if ip and is_blocked_ip(ip, tenant_id):
        decision, score = "deny", 0
        factors.append("source IP is in the block list")
    if payload.get("mfa") is False:
        score -= 25
        factors.append("MFA is not present")
    if payload.get("encrypted") is False:
        score -= 20
        factors.append("connection is not encrypted")
    posture = _text(payload.get("posture"), 40).lower()
    if posture in ("compromised", "infected", "unpatched", "jailbroken", "rooted"):
        score -= 45
        factors.append(f"device posture is {posture}")
    if not factors:
        factors.append("managed asset with valid posture")
    score = max(0, min(100, score))
    if decision == "allow":
        if score >= 70:
            decision = "allow"
        elif score >= 40:
            decision = "step_up"
        else:
            decision = "deny"
    if decision == "deny" and asset and asset.get("criticality") == "critical":
        factors.append("Containment requires a separately approved playbook.")
    alert_ids: list[str] = []
    if decision != "allow" and ingest:
        from .pipeline import ingest_event
        event = {
            "event_type": "zero_trust_denied", "source": "zero-trust", "ts": utcnow(),
            "data": {"hostname": host or (asset or {}).get("hostname") or "unknown", "src_ip": ip,
                     "user": user, "decision": decision, "trust_score": score, "factors": factors},
        }
        result = ingest_event(tenant_id, "zero-trust", event, actor=actor or "zero-trust")
        alert_ids = result.get("alerts") or []
    return {
        "enabled": True, "decision": decision, "trust_score": score,
        "asset": {"id": asset["id"], "hostname": asset.get("hostname"), "asset_type": asset.get("asset_type"),
                  "criticality": asset.get("criticality")} if asset else None,
        "factors": factors, "alerts": alert_ids,
        "note": "Zero-trust decisions use asset state, tags, block lists, and supplied context.",
    }


# ------------------------------------------------------------------ OSI coverage
def osi_layer_for(event_type: str, raw: dict[str, Any] | None = None) -> int:
    text = f"{event_type or ''} {json_key(raw or {})}".lower()
    if any(word in text for word in ("physical", "tamper", "usb_insert")):
        return 1
    if any(word in text for word in ("arp", "mac_address", "vlan", "switch_port")):
        return 2
    if any(word in text for word in ("port_scan", "network_", "ids_alert", "firewall", "flow", "routing", "icmp")):
        return 3
    if any(word in text for word in ("tcp", "udp", "syn_scan", "transport")):
        return 4
    if any(word in text for word in ("session", "auth_", "login", "mfa", "enroll", "password")):
        return 5
    if any(word in text for word in ("tls", "cert", "certificate", "dns", "encrypt", "fim", "file_")):
        return 6
    return 7


def json_key(value: Any) -> str:
    try:
        import json
        return json.dumps(value, default=str)[:500]
    except Exception:
        return ""


def osi_coverage(tenant_id: str) -> dict[str, Any]:
    config = get_config(tenant_id)["osi"]
    db = get_db()
    rows = db.query(
        "SELECT event_type, COUNT(*) AS c FROM events WHERE tenant_id=? GROUP BY event_type ORDER BY c DESC LIMIT 300",
        (tenant_id,))
    counts = {1: 0, 2: 0, 3: 0, 4: 0, 5: 0, 6: 0, 7: 0}
    by_type: list[dict[str, Any]] = []
    for row in rows:
        layer = osi_layer_for(row["event_type"] or "")
        counts[layer] += int(row["c"])
        by_type.append({"event_type": row["event_type"], "count": row["c"], "layer": layer})
    layers = []
    for number in range(1, 8):
        info = OSI_LAYERS[number]
        layers.append({"layer": number, "name": info["name"], "controls": info["controls"],
                       "event_count": counts[number], "active": counts[number] > 0})
    return {"enabled": bool(config.get("enabled", True)), "layers": layers, "event_types": by_type[:100],
            "covered_layers": sum(1 for n in counts if counts[n] > 0),
            "note": "Layer counts come from ingested events mapped by event type. A zero count means no event "
                    "for that layer was seen yet, not that the layer is safe."}


# ------------------------------------------------------------------ IDS / IPS
IDS_SIGNATURES: list[dict[str, Any]] = [
    {"name": "sql_injection", "severity": "high", "layer": 7,
     "pattern": r"(?i)(union\s+select|or\s+1\s*=\s*1|sleep\s*\(|benchmark\s*\(|information_schema|xp_cmdshell)"},
    {"name": "cross_site_scripting", "severity": "medium", "layer": 7,
     "pattern": r"(?i)(<script|javascript:|onerror\s*=|onload\s*=)"},
    {"name": "path_traversal", "severity": "high", "layer": 7,
     "pattern": r"(?i)(\.\./|\.\.\\|%2e%2e%2f|/etc/passwd|win\.ini)"},
    {"name": "command_injection", "severity": "high", "layer": 7,
     "pattern": r"(?i)(;\s*(cat|wget|curl|nc|bash|sh)\b|\|\s*(nc|bash|sh)\b|\$\{jndi:)"},
    {"name": "sensitive_file_access", "severity": "medium", "layer": 7,
     "pattern": r"(?i)(/\.git/config|/\.env\b|/wp-admin|/phpmyadmin|/actuator/env)"},
]
SCANNER_UA = ("sqlmap", "nikto", "nmap", "masscan", "zgrab", "acunetix", "nessus", "openvas", "dirbuster")
BAD_PORTS = {23, 135, 139, 445, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017}


def _ids_findings(item: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    joined = " ".join(_text(item.get(k), 2000) for k in ("url", "path", "payload", "query", "body"))
    for sig in IDS_SIGNATURES:
        match = re.search(sig["pattern"], joined)
        if match:
            findings.append({"signature": sig["name"], "severity": sig["severity"], "layer": sig["layer"],
                             "evidence": match.group(0)[:120]})
    ua = _text(item.get("user_agent"), 300).lower()
    if any(name in ua for name in SCANNER_UA):
        findings.append({"signature": "scanner_user_agent", "severity": "medium", "layer": 7,
                         "evidence": ua[:120]})
    ports = item.get("ports")
    if isinstance(ports, list):
        clean_ports = set()
        for port in ports[:200]:
            try:
                if isinstance(port, bool):
                    continue
                number = int(port)
            except (TypeError, ValueError, OverflowError):
                continue
            if 0 < number <= 65535:
                clean_ports.add(number)
        if len(clean_ports) >= 15:
            findings.append({"signature": "port_scan", "severity": "high", "layer": 3,
                             "evidence": f"{len(clean_ports)} destination ports"})
        risky = clean_ports & BAD_PORTS
        if risky:
            findings.append({"signature": "risky_service_exposure", "severity": "medium", "layer": 4,
                             "evidence": "ports " + ",".join(str(p) for p in sorted(risky)[:10])})
    dns_name = _text(item.get("dns") or item.get("domain"), 300)
    if dns_name:
        label = dns_name.split(".")[0][:120]
        if len(label) >= 45:
            counts = {ch: label.count(ch) for ch in set(label)}
            entropy = -sum((c / len(label)) * math.log2(c / len(label)) for c in counts.values())
            if entropy > 4.0:
                findings.append({"signature": "dns_tunneling_or_dga", "severity": "medium", "layer": 6,
                                 "evidence": f"label length {len(label)}, entropy {entropy:.1f}"})
    return findings


def inspect_ids(tenant_id: str, payload: Any, actor: str) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("request body must be an object")
    config = get_config(tenant_id)["ids_ips"]
    if not config.get("enabled", True):
        raise ValueError("IDS/IPS is disabled in defense settings")
    events = payload["events"] if isinstance(payload.get("events"), list) else [payload]
    if not events:
        raise ValueError("provide one event or an events list")
    if len(events) > 200:
        raise ValueError("at most 200 events per request")
    from .pipeline import ingest_event
    results: list[dict[str, Any]] = []
    all_alerts: list[str] = []
    blocked: list[str] = []
    for raw in events:
        if not isinstance(raw, dict):
            continue
        src_ip = _text(raw.get("src_ip") or raw.get("source_ip"), 64)
        if src_ip:
            try:
                ipaddress.ip_address(src_ip)
            except ValueError:
                src_ip = ""
        dst_ip = _text(raw.get("dst_ip") or raw.get("destination_ip"), 64)
        dst_port: int | None = None
        try:
            port_value = raw.get("dst_port") if raw.get("dst_port") is not None else raw.get("destination_port")
            if port_value is not None and not isinstance(port_value, bool):
                port_number = int(port_value)
                if 0 < port_number <= 65535:
                    dst_port = port_number
        except (TypeError, ValueError, OverflowError):
            dst_port = None
        host = _text(raw.get("hostname") or raw.get("host"), 120) or src_ip or "unknown"
        findings = _ids_findings(raw)
        is_blocked = False
        if findings and config.get("mode") == "block" and src_ip:
            is_blocked = _block_ip(tenant_id, src_ip, kind="ids_ips", source=host,
                                   reason=f"IDS signatures: {', '.join(f['signature'] for f in findings)}",
                                   actor=actor)
            if is_blocked:
                blocked.append(src_ip)
        severity = 1 if any(f["severity"] in ("high", "critical") for f in findings) else 2
        data = {"hostname": host, "src_ip": src_ip, "dst_ip": dst_ip,
                "dst_port": dst_port,
                "protocol": _text(raw.get("protocol"), 16), "url": _text(raw.get("url") or raw.get("path"), 500),
                "ids": {"severity": severity, "signatures": [f["signature"] for f in findings],
                        "blocked": is_blocked, "mode": config.get("mode", "detect")},
                "findings": findings}
        event = {"event_type": "ids_alert" if findings else "ids_checked", "source": "ids-ips",
                 "ts": utcnow(), "data": data}
        ingested = ingest_event(tenant_id, "ids-ips", event, actor=actor or "ids-ips")
        alert_ids = ingested.get("alerts") or []
        all_alerts.extend(alert_ids)
        results.append({"hostname": host, "src_ip": src_ip, "findings": findings, "blocked": is_blocked,
                        "alerts": alert_ids, "matched_rules": ingested.get("matches") or 0})
    if not results:
        raise ValueError("no valid event objects in request")
    record_action(tenant_id, kind="ids_ips", action="inspect", source=actor or "ids-ips",
                  target=f"{len(results)} events", auto=config.get("mode") == "block",
                  reason="IDS/IPS inspection", detail={"mode": config.get("mode"), "findings": sum(len(r["findings"]) for r in results),
                                                       "blocked": blocked}, actor=actor)
    return {"ok": True, "mode": config.get("mode", "detect"), "analyzed": len(results),
            "findings": sum(len(r["findings"]) for r in results), "blocked": blocked,
            "alerts": all_alerts, "results": results}


# ------------------------------------------------------------------ email security
PHISH_WORDS = ("verify your account", "urgent", "password expires", "reset your password", "invoice",
               "payment failed", "wire transfer", "gift card", "login now", "confirm your identity", "suspend")
RISKY_TLD = ("xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "zip", "mov", "work", "rest")
RISKY_EXT = (".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".ps1", ".hta", ".jar", ".iso", ".lnk")


def analyze_email(tenant_id: str, payload: Any, actor: str) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("request body must be an object")
    config = get_config(tenant_id)["email"]
    if not config.get("enabled", True):
        raise ValueError("email monitoring is disabled in defense settings")
    sender = _text(payload.get("sender") or payload.get("from"), 200).lower()
    recipient = _text(payload.get("recipient") or payload.get("to"), 200).lower()
    subject = _text(payload.get("subject"), 500)
    body = _text(payload.get("body"), 20000)
    reply_to = _text(payload.get("reply_to"), 200).lower()
    raw_headers = payload["headers"] if isinstance(payload.get("headers"), dict) else {}
    headers = {str(k).strip().lower(): v for k, v in list(raw_headers.items())[:50]}
    if not sender and not subject and not body:
        raise ValueError("provide sender, subject, or body")
    findings: list[dict[str, Any]] = []
    score = 0
    if sender and not EMAIL_RE.match(sender):
        findings.append({"type": "invalid_sender", "severity": "medium", "detail": "sender is not a valid email"})
        score += 20
    auth_fail = []
    for key in ("spf", "dkim", "dmarc"):
        value = _text(headers.get(key), 30).lower()
        if value in ("fail", "softfail", "temperror", "permerror", "missing", "none"):
            auth_fail.append(f"{key}={value}")
    if auth_fail:
        findings.append({"type": "email_auth_fail", "severity": "high", "detail": ", ".join(auth_fail)})
        score += 35
    if sender and reply_to and EMAIL_RE.match(reply_to):
        sender_domain = sender.split("@")[-1]
        reply_domain = reply_to.split("@")[-1]
        if sender_domain and reply_domain and sender_domain != reply_domain:
            findings.append({"type": "reply_to_mismatch", "severity": "medium",
                             "detail": f"from {sender_domain}, reply-to {reply_domain}"})
            score += 20
    lowered = f"{subject} {body}".lower()
    matched_words = [w for w in PHISH_WORDS if w in lowered]
    if matched_words:
        findings.append({"type": "phishing_language", "severity": "medium",
                         "detail": ", ".join(matched_words[:5])})
        score += 15
    links = payload["links"] if isinstance(payload.get("links"), list) else []
    urls = [str(x)[:500] for x in links[:50]] + re.findall(r"https?://[^\s<>'\"]{4,300}", body)[:50]
    bad_links = []
    for url in urls:
        host = (urlparse(url).hostname or "").lower()
        tld = host.rsplit(".", 1)[-1] if "." in host else ""
        if url.lower().startswith("http://") or tld in RISKY_TLD or any(k in url.lower() for k in
                                                                       ("login", "verify", "password", "pay")):
            bad_links.append(url[:160])
    if bad_links:
        findings.append({"type": "suspicious_links", "severity": "high",
                         "detail": f"{len(bad_links)} suspicious link(s), for example {bad_links[0]}"})
        score += 30
    attachments = payload["attachments"] if isinstance(payload.get("attachments"), list) else []
    risky_files = []
    for att in attachments[:50]:
        if isinstance(att, dict):
            name = _text(att.get("name"), 200).lower()
            sha = _text(att.get("sha256"), 64).lower()
            if name.endswith(RISKY_EXT):
                risky_files.append(name)
            if sha:
                row = get_db().one("SELECT id FROM indicators WHERE tenant_id=? AND value=?", (tenant_id, sha))
                if row:
                    risky_files.append(f"{name} (known hash)")
        elif isinstance(att, str) and att.lower().endswith(RISKY_EXT):
            risky_files.append(_text(att, 200))
    if risky_files:
        findings.append({"type": "risky_attachment", "severity": "high",
                         "detail": ", ".join(risky_files[:5])})
        score += 30
    source_ip = _text(payload.get("source_ip"), 64)
    if source_ip:
        try:
            ipaddress.ip_address(source_ip)
        except ValueError:
            source_ip = ""
        if source_ip and is_blocked_ip(source_ip, tenant_id):
            findings.append({"type": "blocked_source_ip", "severity": "high", "detail": source_ip})
            score += 30
    if sender:
        row = get_db().one("SELECT id FROM indicators WHERE tenant_id=? AND value=? AND" + _ACTIVE_BLOCK,
                           (tenant_id, sender, utcnow()))
        if row:
            findings.append({"type": "blocked_sender", "severity": "high", "detail": sender})
            score += 35
    blocked: list[str] = []
    if findings and (config.get("mode") == "block" or payload.get("block") is True):
        if config.get("block_sender", True) and sender and EMAIL_RE.match(sender):
            if _block_indicator(tenant_id, "email", sender, kind="email", source=sender,
                                reason="email threat"):
                blocked.append(sender)
            domain = sender.split("@")[-1]
            if domain and _block_indicator(tenant_id, "domain", domain, kind="email", source=sender,
                                           reason="email threat"):
                blocked.append(domain)
        if source_ip and _block_ip(tenant_id, source_ip, kind="email", source=sender or "email",
                                   reason="email threat", actor=actor):
            blocked.append(source_ip)
    severity = "high" if score >= 50 else ("medium" if score >= 25 else "low")
    data = {"email": {"sender": sender, "recipient": recipient, "subject": subject,
                      "reply_to": reply_to, "source_ip": source_ip, "links_found": len(urls),
                      "attachments": len(attachments)},
            "findings": findings, "score": min(100, score), "severity": severity, "blocked": blocked,
            "mode": config.get("mode", "detect")}
    from .pipeline import ingest_event
    event = {"event_type": "email_threat" if findings else "email_scanned", "source": "email-gateway",
             "ts": utcnow(), "data": data}
    ingested = ingest_event(tenant_id, "email-gateway", event, actor=actor or "email-gateway")
    alert_ids = ingested.get("alerts") or []
    record_action(tenant_id, kind="email", action="analyze", source=sender or "email",
                  target=subject[:120] or "email", auto=bool(blocked), reason=f"{len(findings)} finding(s)",
                  detail={"severity": severity, "score": min(100, score), "blocked": blocked}, actor=actor)
    return {"ok": True, "severity": severity, "score": min(100, score), "findings": findings,
            "blocked": blocked, "alerts": alert_ids, "mode": config.get("mode", "detect")}


# ------------------------------------------------------------------ integrations
def catalog() -> dict[str, dict[str, Any]]:
    return {key: {**value, "id": key} for key, value in INTEGRATIONS.items()}


def get_integrations(tenant_id: str) -> dict[str, Any]:
    stored = _setting(tenant_id, "integrations_config", {})
    saved = stored if isinstance(stored, dict) else {}
    items = []
    for key, meta in INTEGRATIONS.items():
        row = saved[key] if isinstance(saved.get(key), dict) else {}
        items.append({
            "id": key, "name": meta["name"], "category": meta["category"],
            "requires_key": meta["requires_key"], "setup": meta["setup"],
            "enabled": bool(row.get("enabled")), "api_key_set": bool(row.get("api_key")),
            "endpoint": row.get("endpoint") or "", "mode": row.get("mode") or "monitor",
            "threshold": row.get("threshold") or 0, "last_event": row.get("last_event"),
            "updated_at": row.get("updated_at"), "webhook": f"/api/integrations/{key}/events",
        })
    return {"integrations": items,
            "by_category": {cat: [i for i in items if i["category"] == cat]
                            for cat in ("payment", "erp", "darkweb", "social")},
            "note": "API keys are write-only. The API never returns a saved key."}


def save_integration(tenant_id: str, provider: str, payload: Any, actor: str) -> dict[str, Any]:
    if provider not in INTEGRATIONS:
        raise ValueError(f"unknown integration '{provider}'")
    if not isinstance(payload, dict):
        raise ValueError("request body must be an object")
    stored = _setting(tenant_id, "integrations_config", {})
    saved = stored if isinstance(stored, dict) else {}
    row = saved[provider] if isinstance(saved.get(provider), dict) else {}
    if "enabled" in payload:
        if not isinstance(payload["enabled"], bool):
            raise ValueError("enabled must be true or false")
        row["enabled"] = payload["enabled"]
    if "mode" in payload:
        if payload["mode"] not in ("monitor", "block"):
            raise ValueError("mode must be monitor or block")
        row["mode"] = payload["mode"]
    if "endpoint" in payload:
        endpoint = _text(payload["endpoint"], 300)
        if endpoint:
            parsed = urlparse(endpoint)
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                raise ValueError("endpoint must be an http:// or https:// URL")
        row["endpoint"] = endpoint
    if "api_key" in payload:
        key = _text(payload["api_key"], 400)
        row["api_key"] = key
    if "threshold" in payload:
        if isinstance(payload["threshold"], bool):
            raise ValueError("threshold must be a number")
        try:
            threshold = float(payload["threshold"])
        except (TypeError, ValueError):
            raise ValueError("threshold must be a number")
        if not math.isfinite(threshold) or threshold < 0 or threshold > 1_000_000_000_000:
            raise ValueError("threshold must be between 0 and 1e12")
        row["threshold"] = threshold
    row["updated_at"] = utcnow()
    row["updated_by"] = actor
    if INTEGRATIONS[provider]["requires_key"] and row.get("enabled") and not row.get("api_key"):
        raise ValueError("this integration needs an API key before it can be enabled")
    saved[provider] = row
    _save_setting(tenant_id, "integrations_config", saved)
    audit(tenant_id, actor, "integration.config.update", target=provider,
          detail={k: payload[k] for k in ("enabled", "mode", "endpoint", "threshold") if k in payload}
          | {"api_key_changed": "api_key" in payload and bool(payload["api_key"])})
    items = get_integrations(tenant_id)["integrations"]
    return {"ok": True, "integration": next(i for i in items if i["id"] == provider)}


PAYMENT_RISK_EVENTS = ("refund", "payout_override", "chargeback", "admin_override", "credentials_change",
                       "merchant_change", "large_withdrawal")
ERP_RISK_EVENTS = ("privilege_change", "role_change", "data_export", "bulk_export", "vendor_change",
                   "record_delete", "mass_delete", "audit_clear", "login_failed", "price_override")


def ingest_integration_event(tenant_id: str, provider: str, payload: Any, actor: str) -> dict[str, Any]:
    if provider not in INTEGRATIONS:
        raise ValueError(f"unknown integration '{provider}'")
    meta = INTEGRATIONS[provider]
    if meta["category"] not in ("payment", "erp"):
        raise ValueError("this integration does not accept gateway or ERP events; use the OSINT endpoints")
    if not isinstance(payload, dict):
        raise ValueError("request body must be an object")
    stored = _setting(tenant_id, "integrations_config", {})
    saved = stored.get(provider) if isinstance(stored, dict) else None
    if not isinstance(saved, dict) or not saved.get("enabled"):
        raise ValueError(f"integration '{provider}' is not enabled")
    event_kind = _text(payload.get("event_type") or payload.get("action") or payload.get("type"), 80).lower()
    findings: list[dict[str, Any]] = []
    score = 0
    if meta["category"] == "payment":
        if event_kind in PAYMENT_RISK_EVENTS:
            findings.append({"type": "risky_payment_event", "severity": "high", "detail": event_kind})
            score += 35
        amount = 0.0
        try:
            amount = float(payload.get("amount") or payload.get("amount_bdt") or 0)
        except (TypeError, ValueError):
            amount = 0.0
        if not math.isfinite(amount) or amount < 0:
            amount = 0.0
        threshold = float(saved.get("threshold") or 0)
        if threshold and amount >= threshold:
            findings.append({"type": "amount_above_threshold", "severity": "medium",
                             "detail": f"amount {amount} >= {threshold}"})
            score += 25
        status_value = _text(payload.get("status"), 30).lower()
        if status_value in ("failed", "rejected", "disputed"):
            findings.append({"type": "failed_or_disputed", "severity": "low", "detail": status_value})
            score += 10
    else:
        if event_kind in ERP_RISK_EVENTS:
            severity = "high" if event_kind in ("privilege_change", "role_change", "mass_delete",
                                                "audit_clear", "vendor_change") else "medium"
            findings.append({"type": "risky_erp_event", "severity": severity, "detail": event_kind})
            score += 30 if severity == "high" else 20
        if payload.get("bulk") is True or payload.get("record_count", 0) and _safe_int(payload.get("record_count")) > 500:
            findings.append({"type": "bulk_operation", "severity": "medium", "detail": "large record change"})
            score += 25
        hour = _safe_int(payload.get("hour"), -1)
        if hour >= 0 and (hour < 6 or hour > 22):
            findings.append({"type": "outside_business_hours", "severity": "low", "detail": f"hour {hour}"})
            score += 10
    source_ip = _text(payload.get("source_ip") or payload.get("ip"), 64)
    if source_ip:
        try:
            ipaddress.ip_address(source_ip)
        except ValueError:
            source_ip = ""
        if source_ip and is_blocked_ip(source_ip, tenant_id):
            findings.append({"type": "blocked_source_ip", "severity": "high", "detail": source_ip})
            score += 35
    actor_value = _text(payload.get("user") or payload.get("customer") or payload.get("actor"), 120)
    if actor_value:
        row = get_db().one(
            "SELECT id FROM indicators WHERE tenant_id=? AND lower(value)=lower(?) AND" + _ACTIVE_BLOCK,
            (tenant_id, actor_value, utcnow()))
        if row:
            findings.append({"type": "blocked_actor", "severity": "high", "detail": actor_value})
            score += 35
    blocked: list[str] = []
    if findings and saved.get("mode") == "block" and source_ip:
        if _block_ip(tenant_id, source_ip, kind=meta["category"], source=actor_value or provider,
                     reason=f"{meta['category']} event {event_kind}"):
            blocked.append(source_ip)
    safe_payload = {str(k)[:60]: (v[:300] if isinstance(v, str) else v)
                    for k, v in list(payload.items())[:40]
                    if isinstance(v, (str, int, float, bool)) or v is None}
    data = {"integration": provider, "kind": meta["category"], "event_type": event_kind,
            "actor": actor_value, "source_ip": source_ip, "amount": _safe_float(payload.get("amount")),
            "findings": findings, "score": min(100, score), "blocked": blocked, "payload": safe_payload}
    event_type = f"{meta['category']}_threat" if findings else f"{meta['category']}_event"
    from .pipeline import ingest_event
    event = {"event_type": event_type, "source": f"integration:{provider}", "ts": utcnow(), "data": data}
    ingested = ingest_event(tenant_id, f"integration:{provider}", event, actor=actor or provider)
    alert_ids = ingested.get("alerts") or []
    if isinstance(stored, dict):
        row = saved if isinstance(saved, dict) else {}
        row["last_event"] = utcnow()
        stored[provider] = row
        _save_setting(tenant_id, "integrations_config", stored)
    record_action(tenant_id, kind=meta["category"], action="monitor_event", source=provider,
                  target=actor_value or source_ip or event_kind or provider,
                  auto=bool(blocked), reason=f"{len(findings)} finding(s)",
                  detail={"event_type": event_kind, "findings": len(findings), "blocked": blocked}, actor=actor)
    return {"ok": True, "provider": provider, "category": meta["category"], "findings": findings,
            "score": min(100, score), "blocked": blocked, "alerts": alert_ids}


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        if isinstance(value, bool):
            return default
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def _safe_float(value: Any) -> float:
    try:
        if isinstance(value, bool):
            return 0.0
        number = float(value)
        return number if math.isfinite(number) else 0.0
    except (TypeError, ValueError, OverflowError):
        return 0.0


# ------------------------------------------------------------------ assets
def normalize_asset_type(value: Any) -> str:
    raw = _text(value or "workstation", 40).lower().replace(" ", "_").replace("-", "_")
    raw = ASSET_ALIASES.get(raw, raw)
    if raw not in ASSET_TYPES:
        raise ValueError("asset_type must be one of: " + ", ".join(sorted(ASSET_TYPES)))
    return raw


def add_asset(tenant_id: str, payload: Any, actor: str) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("request body must be an object")
    hostname = _text(payload.get("hostname") or payload.get("name"), 120)
    if not hostname or not HOST_RE.fullmatch(hostname):
        raise ValueError("hostname must start with a letter or digit and use only letters, digits, dot, dash, underscore")
    ip = _text(payload.get("ip"), 64)
    if ip:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            raise ValueError("ip must be a valid IPv4 or IPv6 address")
    os_name = _text(payload.get("os"), 80) or None
    site = _text(payload.get("site"), 80) or None
    tags_in = payload.get("tags")
    tags: list[str] = []
    if isinstance(tags_in, list):
        for tag in tags_in[:20]:
            clean = _text(tag, 40).lower()
            if clean and clean not in tags:
                tags.append(clean)
    db = get_db()
    existing = db.one("SELECT * FROM assets WHERE tenant_id=? AND hostname=?", (tenant_id, hostname))
    raw_type = payload.get("asset_type") or payload.get("type")
    if not raw_type and existing:
        raw_type = existing.get("asset_type")
    asset_type = normalize_asset_type(raw_type)
    if "isolated" in tags:
        raise ValueError("isolation requires an approved playbook")
    if asset_type == "plc" and "ot" not in tags:
        tags.insert(0, "ot")
    raw_criticality = payload.get("criticality") or (existing.get("criticality") if existing else None) or "medium"
    criticality = _text(raw_criticality, 20).lower()
    if criticality not in CRITICALITIES + ("unknown",):
        raise ValueError("criticality must be informational, low, medium, high, critical, or unknown")
    if existing:
        old_tags = unj(existing.get("tags_json"), [])
        old_tags = old_tags if isinstance(old_tags, list) else []
        merged_tags = list(dict.fromkeys([*old_tags, *tags]))[:30]
        db.execute("UPDATE assets SET ip=?, os=?, site=?, criticality=?, asset_type=?, tags_json=?, updated_at=?"
                   " WHERE id=?",
                   (ip or existing.get("ip"), os_name or existing.get("os"), site or existing.get("site"),
                    criticality, asset_type, j(merged_tags), utcnow(), existing["id"]))
        asset_id, created = existing["id"], False
    else:
        asset_id, created = str(uuid.uuid4()), True
        db.execute(
            "INSERT INTO assets (id, tenant_id, hostname, ip, os, site, criticality, agent_id, tags_json,"
            " asset_type, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (asset_id, tenant_id, hostname, ip or None, os_name, site, criticality, None, j(tags), asset_type,
             utcnow(), utcnow()))
    audit(tenant_id, actor, "asset.register", target=hostname,
          detail={"asset_type": asset_type, "created": created, "criticality": criticality})
    return {"ok": True, "id": asset_id, "created": created, "hostname": hostname, "ip": ip or None,
            "asset_type": asset_type, "asset_type_label": ASSET_TYPES[asset_type]["label"],
            "guide": ASSET_TYPES[asset_type]["guide"], "tags": tags}


def _cutoff(stale_hours: int) -> str:
    from datetime import timedelta
    return (datetime.now(timezone.utc) - timedelta(hours=stale_hours)).strftime("%Y-%m-%dT%H:%M:%SZ")


def asset_monitoring(tenant_id: str) -> dict[str, Any]:
    config = get_config(tenant_id)["asset_monitoring"]
    db = get_db()
    stale_hours = int(config.get("stale_hours", 24))
    cutoff = _cutoff(stale_hours)
    rows = db.query("SELECT * FROM assets WHERE tenant_id=? ORDER BY hostname LIMIT 1000", (tenant_id,))
    counts: dict[str, int] = {key: 0 for key in ASSET_TYPES}
    unmonitored: list[str] = []
    assets: list[dict[str, Any]] = []
    for row in rows:
        asset_type = row["asset_type"] if row.get("asset_type") in ASSET_TYPES else "other"
        counts[asset_type] = counts.get(asset_type, 0) + 1
        tags = unj(row.get("tags_json"), [])
        tags = tags if isinstance(tags, list) else []
        agent = db.one("SELECT id, status, version, last_seen FROM agents WHERE tenant_id=? AND hostname=?",
                       (tenant_id, row.get("hostname")))
        last_event = db.one(
            "SELECT MAX(ingest_at) AS ts FROM events WHERE tenant_id=? AND asset_id=?",
            (tenant_id, row["id"])) or {}
        open_alerts = db.one(
            "SELECT COUNT(*) AS c FROM alerts WHERE tenant_id=? AND status IN ('new','triaged','investigating')"
            " AND json_extract(entity_json,'$.host')=?", (tenant_id, row.get("hostname"))) or {"c": 0}
        needs_agent = bool((ASSET_TYPES.get(asset_type) or {}).get("agent"))
        has_agent = bool(agent and agent.get("status") in ("active", "enrolled"))
        fresh = bool((last_event.get("ts") or "") >= cutoff)
        if needs_agent:
            monitored = has_agent
        else:
            monitored = fresh or bool(agent)
        if not monitored:
            unmonitored.append(row.get("hostname") or row.get("ip") or row["id"])
        assets.append({**row, "asset_type": asset_type, "asset_type_label": ASSET_TYPES[asset_type]["label"],
                       "tags": tags, "agent": agent, "last_event": last_event.get("ts"),
                       "open_alerts": int(open_alerts.get("c") or 0), "isolated": "isolated" in tags,
                       "monitored": monitored, "needs_agent": needs_agent, "has_agent": has_agent})
    return {"assets": assets, "counts": counts, "total": len(assets), "unmonitored": unmonitored,
            "stale_hours": stale_hours, "types": {
                key: {"label": value["label"], "agent": value["agent"], "guide": value["guide"]}
                for key, value in ASSET_TYPES.items()}}


# ------------------------------------------------------------------ OSINT: social / exposure / dark web
def _valid_public_url(url: str) -> bool:
    if len(url) > 500 or any(ord(ch) < 33 for ch in url):
        return False
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    host = parsed.hostname.lower().rstrip(".")
    if host in ("localhost",) or host.endswith((".local", ".internal")):
        return False
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError:
        return False
    if not infos:
        return False
    for info in infos:
        address = str(info[4][0]).split("%", 1)[0]
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return False
        if not ip.is_global:
            return False
    return True


class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections = 3

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urlparse(newurl).netloc != urlparse(req.full_url).netloc or urlparse(newurl).scheme != "https" or not _valid_public_url(newurl):
            raise urllib.error.HTTPError(newurl, code, "redirect to non-public address blocked", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _fetch_public_page(url: str, timeout: float = 5.0) -> tuple[bool, str, str]:
    if not _valid_public_url(url):
        return False, "URL is not public", ""
    req = urllib.request.Request(url, headers={"User-Agent": "RAVXOR-NYXARA-OSINT/1.0", "Accept": "text/html"})
    try:
        opener = urllib.request.build_opener(_SafeRedirect())
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(512 * 1024)
            ctype = resp.headers.get("Content-Type", "")
            if "text/html" not in ctype and "text/plain" not in ctype:
                return False, "not an HTML page", ""
            return True, resp.geturl(), raw.decode("utf-8", "ignore")
    except Exception as exc:
        return False, f"fetch failed: {str(exc)[:120]}", ""


def _public_exposure(account: dict[str, Any], html: str, final_url: str) -> tuple[str, list[dict[str, Any]]]:
    lowered = html.lower()
    findings: list[dict[str, Any]] = []
    private_markers = ("log in", "login", "sign in", "private account", "this account is private",
                       "page isn't available", "page not found", "content isn't available")
    public_markers = ('property="og:title"', "followers", "posts")
    visibility = "unknown"
    if any(m in lowered for m in ("this account is private", "private account")):
        visibility = "private"
    elif any(m in lowered for m in public_markers):
        visibility = "public"
    elif any(m in lowered for m in private_markers) and "og:title" not in lowered:
        visibility = "private"
    if visibility == "public":
        findings.append({"type": "public_social_profile", "platform": account.get("platform"),
                         "handle": account.get("handle"), "severity": "medium",
                         "detail": "profile is publicly reachable"})
        if re.search(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", html):
            findings.append({"type": "email_public_on_profile", "severity": "high",
                             "detail": "an email address appears on the public page"})
        if re.search(r"(\+?88)?0?1[3-9]\d{8}", html) or re.search(r"\b(phone|mobile|whatsapp|address|home address)\b",
                                                                  lowered[:2000]):
            findings.append({"type": "personal_info_public", "severity": "medium",
                             "detail": "contact or address wording appears on the public page"})
    elif visibility == "private":
        findings.append({"type": "private_social_profile", "severity": "informational",
                         "detail": "profile is not public from an unauthenticated view"})
    else:
        findings.append({"type": "profile_visibility_unknown", "severity": "low",
                         "detail": "visibility could not be confirmed from the public page"})
    return visibility, findings


def add_social_account(tenant_id: str, payload: Any, actor: str) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("request body must be an object")
    employee = _text(payload.get("employee") or payload.get("name"), 120)
    if len(employee) < 2:
        raise ValueError("employee name is required (2 to 120 characters)")
    platform = _text(payload.get("platform"), 30).lower()
    if platform not in SOCIAL_PLATFORMS:
        raise ValueError("platform must be one of: " + ", ".join(sorted(SOCIAL_PLATFORMS)))
    handle = _text(payload.get("handle") or payload.get("username"), 120)
    if not handle or not HANDLE_RE.fullmatch(handle):
        raise ValueError("handle is required and may use letters, digits, dot, underscore, dash, @")
    email = _text(payload.get("email"), 200).lower() or None
    if email and not EMAIL_RE.match(email):
        raise ValueError("email is not valid")
    profile_url = _text(payload.get("profile_url") or payload.get("url"), 500)
    if profile_url:
        parsed = urlparse(profile_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname or " " in profile_url:
            raise ValueError("profile_url must be an http:// or https:// URL")
        if parsed.username or parsed.password:
            raise ValueError("profile_url must not contain credentials")
    visibility = _text(payload.get("visibility") or "unknown", 20).lower()
    if visibility not in ("public", "private", "unknown"):
        raise ValueError("visibility must be public, private, or unknown")
    db = get_db()
    existing = db.one("SELECT id FROM social_accounts WHERE tenant_id=? AND platform=? AND lower(handle)=lower(?)",
                      (tenant_id, platform, handle))
    if existing:
        db.execute(
            "UPDATE social_accounts SET employee=?, email=?, profile_url=?, visibility=?, updated_at=?"
            " WHERE id=?",
            (employee, email, profile_url or None, visibility, utcnow(), existing["id"]))
        account_id, created = existing["id"], False
    else:
        account_id, created = str(uuid.uuid4()), True
        db.execute(
            "INSERT INTO social_accounts (id, tenant_id, employee, email, platform, handle, profile_url,"
            " visibility, exposure_json, last_checked, status, created_by, created_at, updated_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (account_id, tenant_id, employee, email, platform, handle, profile_url or None, visibility,
             "[]", None, "monitored", actor, utcnow(), utcnow()))
    audit(tenant_id, actor, "osint.social.add", target=f"{platform}:{handle}",
          detail={"employee": employee, "created": created})
    return {"ok": True, "id": account_id, "created": created, "employee": employee, "platform": platform,
            "handle": handle, "visibility": visibility}


def list_social_accounts(tenant_id: str, employee: str | None = None) -> dict[str, Any]:
    db = get_db()
    if employee:
        rows = db.query("SELECT * FROM social_accounts WHERE tenant_id=? AND lower(employee)=lower(?)"
                        " ORDER BY platform, handle", (tenant_id, employee[:120]))
    else:
        rows = db.query("SELECT * FROM social_accounts WHERE tenant_id=? ORDER BY employee, platform LIMIT 500",
                        (tenant_id,))
    accounts = []
    stats = {"total": 0, "public": 0, "private": 0, "unknown": 0, "with_findings": 0}
    for row in rows:
        exposure = unj(row.pop("exposure_json", "[]"), [])
        exposure = exposure if isinstance(exposure, list) else []
        stats["total"] += 1
        if row.get("visibility") in ("public", "private", "unknown"):
            stats[row["visibility"]] += 1
        if any(item.get("type") != "private_social_profile" and item.get("severity") not in
               ("informational", "low") for item in exposure):
            stats["with_findings"] += 1
        accounts.append({**row, "platform_label": SOCIAL_PLATFORMS.get(row["platform"], row.get("platform")),
                         "exposure": exposure})
    return {"accounts": accounts, "stats": stats, "platforms": SOCIAL_PLATFORMS,
            "providers": [i for i in get_integrations(tenant_id)["integrations"] if i["category"] == "social"]}


def _authorize_public(tenant_id: str, actor: str, payload: dict, domains: set[str], kind: str) -> None:
    """Operator-maintained tenant boundaries. A client cannot grant itself a domain."""
    from .config import settings
    if settings.offline:
        raise ValueError("Online checks are disabled for this installation")
    scope = unj(os.getenv("NYX4R4_OSINT_SCOPE", "{}"), {})
    allowed = scope.get(tenant_id) if isinstance(scope, dict) else None
    reference = payload.get("authorization")
    if (not isinstance(reference, str) or not re.fullmatch(r"[a-zA-Z0-9._/-]{4,80}", reference)
            or not isinstance(allowed, list) or not domains or not all(d and d in allowed for d in domains)):
        audit(tenant_id, actor, "osint.external", target=kind, outcome="denied")
        raise ValueError("Online checks require an authorization reference and operator-approved domains")
    audit(tenant_id, actor, "osint.external", target=kind,
          detail={"authorization": reference, "domains": sorted(domains)})


def check_social_accounts(tenant_id: str, payload: Any, actor: str) -> dict[str, Any]:
    if payload is not None and not isinstance(payload, dict):
        raise ValueError("request body must be an object")
    payload = payload or {}
    config = get_config(tenant_id)["osint"]
    if not config.get("enabled", True):
        raise ValueError("OSINT monitoring is disabled in defense settings")
    online = payload.get("online") is True and config.get("online_lookup") is True
    account_id = _text(payload.get("account_id"), 60)
    db = get_db()
    if account_id:
        rows = db.query("SELECT * FROM social_accounts WHERE tenant_id=? AND id=?", (tenant_id, account_id))
    else:
        rows = db.query("SELECT * FROM social_accounts WHERE tenant_id=? ORDER BY updated_at LIMIT 100", (tenant_id,))
    if not rows:
        if account_id:
            raise ValueError("social account not found")
        raise ValueError("no social accounts to check; add an account first")
    if online:
        urls = [urlparse(row["profile_url"]) for row in rows if row.get("profile_url")]
        if len(urls)>5 or any(u.scheme != "https" or u.port not in (None,443) for u in urls):
            raise ValueError("Check at most five HTTPS profiles on port 443 per request")
        _authorize_public(tenant_id, actor, payload, {u.hostname or "" for u in urls}, "profiles")
    # Local exposure indicators (breach, dark web, or imported OSINT records).
    checked = []
    all_alerts: list[str] = []
    for row in rows:
        exposure: list[dict[str, Any]] = []
        visibility = row.get("visibility") or "unknown"
        identifiers = [row.get("handle") or "", row.get("email") or "", row.get("profile_url") or ""]
        identifiers = [v.lower() for v in identifiers if v]
        local_matches = _matching_indicators(tenant_id, identifiers)
        for match in local_matches:
            exposure.append({"type": "indicator_match", "severity": "high", "detail": match["value"],
                             "source": match.get("source"), "tags": match.get("tags")})
        if online and row.get("profile_url"):
            ok, info, html = _fetch_public_page(row["profile_url"])
            if ok:
                visibility, page_findings = _public_exposure(row, html, info)
                exposure.extend(page_findings)
            else:
                exposure.append({"type": "profile_fetch_skipped", "severity": "low", "detail": info})
                if visibility == "public":
                    exposure.append({"type": "public_social_profile", "severity": "medium",
                                     "detail": "marked public by the analyst"})
        else:
            if visibility == "public":
                exposure.append({"type": "public_social_profile", "severity": "medium",
                                 "detail": "marked public by the analyst"})
            elif visibility == "private":
                exposure.append({"type": "private_social_profile", "severity": "informational",
                                 "detail": "marked private by the analyst"})
        db.execute("UPDATE social_accounts SET visibility=?, exposure_json=?, last_checked=?, updated_at=?"
                   " WHERE id=?", (visibility, j(exposure), utcnow(), utcnow(), row["id"]))
        serious = [f for f in exposure if f.get("severity") in ("high", "critical", "medium")]
        alert_ids: list[str] = []
        if serious:
            from .pipeline import ingest_event
            event = {"event_type": "exposure_found", "source": "osint",
                     "ts": utcnow(),
                     "data": {"subject": row["employee"], "kind": "social_media",
                              "platform": row["platform"], "handle": row["handle"],
                              "visibility": visibility,
                              "findings": [{"type": f.get("type"), "severity": f.get("severity")} for f in serious],
                              "risk_score": min(100, 25 * len(serious))}}
            ingested = ingest_event(tenant_id, "osint", event, actor=actor or "osint")
            alert_ids = ingested.get("alerts") or []
            all_alerts.extend(alert_ids)
        checked.append({"id": row["id"], "employee": row["employee"], "platform": row["platform"],
                        "handle": row["handle"], "visibility": visibility, "findings": exposure,
                        "alerts": alert_ids})
    record_action(tenant_id, kind="osint", action="social_check", source=actor or "osint",
                  target=f"{len(checked)} account(s)", reason="social media exposure check",
                  detail={"online": online, "checked": len(checked), "alerts": len(all_alerts)}, actor=actor)
    return {"ok": True, "online": online, "checked": checked, "alerts": all_alerts}


def _matching_indicators(tenant_id: str, values: list[str]) -> list[dict[str, Any]]:
    if not values:
        return []
    db = get_db()
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for value in values[:20]:
        clean = value.strip().lower()
        if not clean or len(clean) > 300:
            continue
        rows = db.query(
            "SELECT id, ioc_type, value, source, tags_json, confidence FROM indicators"
            " WHERE tenant_id=? AND lower(value)=? AND (expires_at IS NULL OR julianday(expires_at)>julianday('now'))"
            " AND (tags_json LIKE '%breach%' OR tags_json LIKE '%darkweb%'"
            " OR tags_json LIKE '%osint%' OR tags_json LIKE '%leak%' OR source LIKE '%hibp%'"
            " OR source LIKE '%dehashed%' OR source LIKE '%leakcheck%' OR source LIKE '%intelx%')",
            (tenant_id, clean))
        for row in rows:
            if row["id"] in seen:
                continue
            seen.add(row["id"])
            tags = unj(row.get("tags_json"), [])
            out.append(_strip_tags_json({**row, "tags": tags if isinstance(tags, list) else []}))
    return out


def _strip_tags_json(row: dict[str, Any]) -> dict[str, Any]:
    row.pop("tags_json", None)
    return row


def import_breach_records(tenant_id: str, payload: Any, actor: str) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("request body must be an object")
    records = payload.get("records")
    if not isinstance(records, list) or not records:
        raise ValueError("records must be a non-empty list")
    if len(records) > 1000:
        raise ValueError("at most 1000 records per request")
    default_source = _text(payload.get("source") or "breach-import", 80)
    db = get_db()
    imported = skipped = 0
    for item in records:
        if not isinstance(item, dict):
            skipped += 1
            continue
        kind = _text(item.get("ioc_type") or item.get("type") or "email", 20).lower()
        value = _text(item.get("value") or item.get("identifier"), 320).lower()
        valid = False
        if kind == "email":
            valid = bool(EMAIL_RE.match(value))
        elif kind == "phone":
            valid = bool(PHONE_RE.match(value)) and len(re.sub(r"\D", "", value)) >= 7
            if valid:
                value = re.sub(r"[\s-]", "", value)
        elif kind == "username":
            valid = bool(HANDLE_RE.match(value))
        elif kind == "domain":
            valid = bool(HOST_RE.fullmatch(value))
        elif kind == "ip":
            try:
                value = str(ipaddress.ip_address(value))
                valid = True
            except ValueError:
                valid = False
        if not valid:
            skipped += 1
            continue
        source = _text(item.get("source") or item.get("breach") or default_source, 80)
        tags = ["breach", "darkweb"]
        if item.get("date"):
            tags.append("dated")
        existing = db.one("SELECT id, tags_json FROM indicators WHERE tenant_id=? AND ioc_type=? AND value=?",
                          (tenant_id, kind, value))
        if existing:
            old_tags = unj(existing.get("tags_json"), [])
            old_tags = old_tags if isinstance(old_tags, list) else []
            if all(tag in old_tags for tag in tags):
                skipped += 1
                continue
            merged = list(dict.fromkeys([*old_tags, *tags]))
            db.execute("UPDATE indicators SET tags_json=?, confidence=MAX(confidence, 0.8) WHERE id=?",
                       (j(merged), existing["id"]))
            imported += 1
            continue
        db.execute(
            "INSERT INTO indicators (id, tenant_id, ioc_type, value, confidence, source, tags_json, expires_at,"
            " created_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (str(uuid.uuid4()), tenant_id, kind, value, 0.8, source, j(tags), None, utcnow()))
        imported += 1
    audit(tenant_id, actor, "darkweb.import", detail={"imported": imported, "skipped": skipped})
    return {"ok": True, "imported": imported, "skipped": skipped}


def _hibp_lookup(api_key: str, account: str) -> dict[str, Any]:
    url = "https://haveibeenpwned.com/api/v3/breachedaccount/" + quote(account, safe="") + "?truncateResponse=false"
    req = urllib.request.Request(url, headers={"User-Agent": "RAVXOR-NYXARA/1.1"})
    req.add_unredirected_header("hibp-api-key", api_key)
    try:
        with urllib.request.urlopen(req, timeout=6) as resp:  # noqa: S310 - fixed public API URL
            data = resp.read(2 * 1024 * 1024).decode("utf-8", "ignore")
            import json as _json
            breaches = _json.loads(data)
            if not isinstance(breaches, list):
                return {"provider": "hibp", "status": "error", "detail": "unexpected response"}
            return {"provider": "hibp", "status": "ok",
                    "breaches": [{"name": _text(b.get("Name"), 120), "date": _text(b.get("BreachDate"), 20),
                                  "data_classes": b.get("DataClasses") or []}
                                 for b in breaches if isinstance(b, dict)][:50]}
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {"provider": "hibp", "status": "ok", "breaches": []}
        return {"provider": "hibp", "status": "error", "detail": f"HTTP {exc.code}"}
    except Exception as exc:
        return {"provider": "hibp", "status": "error", "detail": str(exc)[:160]}


def darkweb_check(tenant_id: str, payload: Any, actor: str) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("request body must be an object")
    config = get_config(tenant_id)["osint"]
    if not config.get("enabled", True):
        raise ValueError("OSINT monitoring is disabled in defense settings")
    identifiers: list[str] = []
    raw_list = payload.get("identifiers")
    if isinstance(raw_list, list):
        identifiers.extend(_text(v, 320).lower() for v in raw_list[:20])
    for key in ("email", "phone", "username", "domain"):
        value = _text(payload.get(key), 320).lower()
        if value:
            if key == "phone":
                value = re.sub(r"[\s-]", "", value)
            identifiers.append(value)
    cleanup = []
    for value in identifiers:
        if value and value not in cleanup and len(value) <= 320:
            cleanup.append(value)
    if not cleanup:
        raise ValueError("provide email, phone, username, domain, or identifiers list")
    matches = _matching_indicators(tenant_id, cleanup)
    provider_checks: list[dict[str, Any]] = []
    stored = _setting(tenant_id, "integrations_config", {})
    saved = stored if isinstance(stored, dict) else {}
    row = saved["hibp"] if isinstance(saved.get("hibp"), dict) else {}
    if row.get("enabled") and row.get("api_key") and payload.get("online") is True and config.get("online_lookup") is True:
        addresses = [value for value in cleanup if EMAIL_RE.fullmatch(value)]
        if len(addresses)>5:
            raise ValueError("Check at most five email addresses per request")
        _authorize_public(tenant_id, actor, payload, {v.rsplit("@", 1)[1] for v in addresses}, "hibp")
        for value in addresses:
            if EMAIL_RE.fullmatch(value):
                provider_checks.append(_hibp_lookup(str(row["api_key"]), value))
    for check in provider_checks:
        for breach in check.get("breaches") or []:
            matches.append({"ioc_type": "email", "value": "HIBP breach: " + _text(breach.get("name"), 120),
                            "source": "hibp", "tags": ["breach", "darkweb"], "confidence": 0.8})
    risk = min(100, 25 * len(matches))
    alert_ids: list[str] = []
    if matches:
        from .pipeline import ingest_event
        event = {"event_type": "exposure_found", "source": "darkweb", "ts": utcnow(),
                 "data": {"subject": _text(payload.get("employee") or payload.get("name"), 120) or cleanup[0],
                          "kind": "darkweb", "identifiers_checked": len(cleanup), "matches": len(matches),
                          "risk_score": risk,
                          "findings": [{"type": "breach_or_darkweb_match", "severity": "high"}]}}
        ingested = ingest_event(tenant_id, "darkweb", event, actor=actor or "darkweb")
        alert_ids = ingested.get("alerts") or []
    return {"ok": True, "identifiers": cleanup, "matches": matches, "risk_score": risk,
            "providers": provider_checks, "alerts": alert_ids,
            "note": "Local breach records and configured providers are checked. Provider lookups need an API key "
                    "in Integrations and internet access."}


def employee_exposure_check(tenant_id: str, payload: Any, actor: str) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("request body must be an object")
    name = _text(payload.get("name") or payload.get("employee") or payload.get("full_name"), 120)
    if len(name) < 2:
        raise ValueError("name is required (2 to 120 characters)")
    email = _text(payload.get("email"), 200).lower()
    phone = re.sub(r"[\s-]", "", _text(payload.get("phone"), 40))
    username = _text(payload.get("username"), 120).lower()
    department = _text(payload.get("department"), 120)
    role = _text(payload.get("role"), 120)
    identifiers = [v for v in (email, phone, username) if v]
    if email and not EMAIL_RE.match(email):
        raise ValueError("email is not valid")
    if phone and not (PHONE_RE.match(phone) and len(re.sub(r"\D", "", phone)) >= 7):
        raise ValueError("phone is not valid")
    if username and not HANDLE_RE.fullmatch(username):
        raise ValueError("username contains unsupported characters")
    db = get_db()
    findings: list[dict[str, Any]] = []
    for match in _matching_indicators(tenant_id, identifiers):
        findings.append({"type": "breach_or_darkweb_match", "severity": "high", "source": match.get("source"),
                         "value": match.get("value"), "tags": match.get("tags")})
    accounts = db.query(
        "SELECT * FROM social_accounts WHERE tenant_id=? AND (lower(employee)=lower(?) OR (email IS NOT NULL AND"
        " lower(email)=?)) ORDER BY platform", (tenant_id, name, email or "\x00"))
    for account in accounts:
        exposure = unj(account.get("exposure_json"), [])
        exposure = exposure if isinstance(exposure, list) else []
        if account.get("visibility") == "public":
            findings.append({"type": "public_social_profile", "severity": "medium",
                             "platform": account["platform"], "handle": account["handle"],
                             "url": account.get("profile_url")})
        for item in exposure:
            if item.get("severity") in ("high", "critical") and item.get("type") not in (
                    "public_social_profile", "breach_or_darkweb_match"):
                findings.append({**item, "platform": account["platform"], "handle": account["handle"]})
    risk = min(100, 20 * sum(1 for f in findings if f.get("severity") in ("high", "critical"))
               + 10 * sum(1 for f in findings if f.get("severity") == "medium")
               + 5 * sum(1 for f in findings if f.get("severity") == "low"))
    severity = ("critical" if risk >= 80 else "high" if risk >= 60 else "medium" if risk >= 30
                else "low" if risk > 0 else "informational")
    report_id = str(uuid.uuid4())
    report_findings = findings[:100]
    db.execute(
        "INSERT INTO exposure_reports (id, tenant_id, subject, kind, risk_score, findings_json, created_by,"
        " created_at) VALUES (?,?,?,?,?,?,?,?)",
        (report_id, tenant_id, name, "employee_osint", risk, j(report_findings), actor, utcnow()))
    alert_ids: list[str] = []
    if findings:
        from .pipeline import ingest_event
        event = {"event_type": "exposure_found", "source": "osint", "ts": utcnow(),
                 "data": {"subject": name, "kind": "employee_osint", "department": department, "role": role,
                          "identifiers_checked": len(identifiers), "findings": report_findings[:20],
                          "risk_score": risk}}
        ingested = ingest_event(tenant_id, "osint", event, actor=actor or "osint")
        alert_ids = ingested.get("alerts") or []
    audit(tenant_id, actor, "osint.employee_check", target=name,
          detail={"findings": len(findings), "risk_score": risk, "report_id": report_id})
    return {"ok": True, "report_id": report_id, "subject": name, "risk_score": risk, "severity": severity,
            "findings": report_findings, "social_accounts": len(accounts), "alerts": alert_ids,
            "note": "Only local records and configured providers are checked. Social pages are read only when a "
                    "public URL is present and online lookup is allowed."}


def exposure_reports(tenant_id: str, limit: int = 50) -> dict[str, Any]:
    rows = get_db().query(
        "SELECT * FROM exposure_reports WHERE tenant_id=? ORDER BY created_at DESC LIMIT ?",
        (tenant_id, max(1, min(limit, 200))))
    for row in rows:
        row["findings"] = unj(row.pop("findings_json", "[]"), [])
    return {"reports": rows}


# ------------------------------------------------------------------ CA certificate
CA_GUIDES = {
    "chrome": "Chrome and Edge on Linux: open chrome://settings/certificates, go to Authorities, Import, select "
              "nyx4r4-ca.crt, and trust it for websites. On Windows: certmgr.msc, Trusted Root Certification "
              "Authorities, Import. On macOS: Keychain Access, System, add the certificate and set Always Trust.",
    "firefox": "Firefox: Settings, Privacy & Security, Certificates, View Certificates, Authorities, Import, "
               "select nyx4r4-ca.crt, and tick 'Trust this CA to identify websites'.",
    "windows": "Run certutil -addstore -f Root nyx4r4-ca.crt in an elevated prompt, then restart the browser.",
    "macos": "Run: sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "
             "nyx4r4-ca.crt, then restart the browser.",
    "linux": "Debian/Ubuntu: copy to /usr/local/share/ca-certificates/nyx4r4-ca.crt and run "
             "sudo update-ca-certificates. Fedora/RHEL: copy to /etc/pki/ca-trust/source/anchors/ and run "
             "sudo update-ca-trust. Arch: trust anchor --store nyx4r4-ca.crt.",
    "android": "Settings, Security, Encryption & credentials, Install a certificate, CA certificate. The file "
               "must be downloaded to the device first. Android shows a security notice for user-installed CAs.",
    "ios": "Download the file, then Settings, General, About, Certificate Trust Settings, enable full trust, "
           "or install through a signed configuration profile.",
}


def ca_certificate() -> dict[str, Any]:
    import hashlib
    from pathlib import Path
    from .config import settings as app_settings
    candidates: list[Path] = []
    if app_settings.tls_cert:
        candidates.append(Path(app_settings.tls_cert))
    candidates += [app_settings.data_dir / "certs" / "nyx4r4-ca.crt",
                   app_settings.data_dir / "certs" / "nyx4r4.crt"]
    pem = ""
    source = ""
    for path in candidates:
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if 0 < len(data) <= 65536 and b"-----BEGIN CERTIFICATE-----" in data:
            pem = data.decode("ascii", "ignore")
            source = str(path)
            break
    if not pem:
        return {"available": False, "pem": "", "fingerprint": "", "source": "",
                "download": "/nyx4r4-ca.crt",
                "note": "No server certificate was found. Run the installer with TLS to create one, or set "
                        "NYX4R4_TLS_CERT. Then download the certificate here.",
                "guides": CA_GUIDES}
    lines = [ln.strip() for ln in pem.splitlines() if ln.strip() and not ln.startswith("-----")]
    import base64
    try:
        der = base64.b64decode("".join(lines))
        fingerprint = hashlib.sha256(der).hexdigest()
    except Exception:
        fingerprint = hashlib.sha256(pem.encode()).hexdigest()
    return {"available": True, "pem": pem, "fingerprint": fingerprint,
            "source": Path(source).name if source else "",
            "download": "/nyx4r4-ca.crt", "guides": CA_GUIDES,
            "note": "Install this certificate as a trusted root on client browsers and devices. Treat the "
                    "certificate as public data; keep the private key secret on the server."}


def defense_overview(tenant_id: str) -> dict[str, Any]:
    from . import honeypot
    db = get_db()
    config = get_config(tenant_id)
    counts = db.one(
        "SELECT COUNT(*) AS actions FROM defense_actions WHERE tenant_id=?", (tenant_id,)) or {"actions": 0}
    blocked = db.one(
        "SELECT COUNT(*) AS c FROM indicators WHERE tenant_id=? AND" + _ACTIVE_BLOCK,
        (tenant_id, utcnow())) or {"c": 0}
    active_rules = db.one(
        "SELECT COUNT(*) AS c FROM rules WHERE tenant_id=? AND status='published'", (tenant_id,)) or {"c": 0}
    return {
        "config": config,
        "honeypot": {"decoys": len(honeypot.DECOYS), "enabled": bool(config["honeypot"]["enabled"]),
                     "immediate_action": bool(config["honeypot"]["immediate_action"])},
        "ids_ips": config["ids_ips"], "zero_trust": config["zero_trust"],
        "actions": list_actions(tenant_id, limit=25), "action_count": int(counts["actions"]),
        "blocked_indicators": int(blocked["c"]), "rules_published": int(active_rules["c"]),
        "osi": osi_coverage(tenant_id),
        "asset_summary": asset_monitoring(tenant_id)["total"],
        "social_summary": list_social_accounts(tenant_id)["stats"],
        "integrations_configured": sum(1 for i in get_integrations(tenant_id)["integrations"] if i["enabled"]),
        "osint": config["osint"],
        "note": "All automatic actions are logged in defense actions and the audit chain.",
    }
