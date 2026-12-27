"""Local alert assessment and case creation.

Detect mode records recommended actions. Protect mode can also open cases.
All containment recommendations require a separate approved playbook.
The model is advisory and cannot select or execute targets.
"""
from __future__ import annotations

import ipaddress
import logging
import re
import uuid
from typing import Any
from urllib.parse import urlparse

from . import ai_runtime, defense
from .config import settings
from .db import get_db, j, unj
from .security import audit, utcnow

SEVERITIES = ("informational", "low", "medium", "high", "critical")
SEVERITY_RANK = {name: idx for idx, name in enumerate(SEVERITIES)}
ACTION_PRIVILEGES = ("block_ip", "block_domain", "block_email", "block_hash",
                     "isolate_host", "disable_user", "open_case")

DEFAULT_CONFIG: dict[str, Any] = {
    "enabled": True,
    "mode": "detect",
    "suggest_only_rules": [],
    "min_severity": "high",
    "min_risk": 70,
    "max_per_run": 20,
    "local_only": True,
    "use_model": False,
    "block_ips": True,
    "block_domains": True,
    "block_emails": True,
    "block_hashes": True,
    "isolate_hosts": True,
    "disable_users": True,
    "open_case": True,
    "allow_private_ips": False,
}

BOOL_KEYS = {key for key, value in DEFAULT_CONFIG.items() if isinstance(value, bool)}
INT_RANGES = {"min_risk": (1, 100), "max_per_run": (1, 100)}
URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$|^[0-9a-fA-F:]{2,39}$")
SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
MD5_RE = re.compile(r"^[a-fA-F0-9]{32}$")
HASH_RE = re.compile(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{64}$")
EVENT_LIMIT = 30


# ------------------------------------------------------------------ settings
def _setting(tenant_id: str, key: str, default: Any) -> Any:
    row = get_db().one("SELECT value_json FROM settings WHERE tenant_id=? AND key=?", (tenant_id, key))
    return unj(row["value_json"], default) if row else default


def _save_setting(tenant_id: str, key: str, value: Any) -> None:
    get_db().execute("INSERT OR REPLACE INTO settings (tenant_id, key, value_json, updated_at) VALUES (?,?,?,?)",
                     (tenant_id, key, j(value), utcnow()))


def _tenant_model(tenant_id: str) -> str:
    row = get_db().one("SELECT settings_json FROM tenants WHERE id=?", (tenant_id,))
    return str(unj(row["settings_json"], {}).get("llm_model", "") or "") if row else ""


def get_config(tenant_id: str) -> dict[str, Any]:
    stored = _setting(tenant_id, "ai_automation_config", {})
    stored = stored if isinstance(stored, dict) else {}
    config: dict[str, Any] = {}
    for key, default in DEFAULT_CONFIG.items():
        if key == "mode" and settings.deployment in ("in-house", "hybrid", "cloud", "managed-soc"):
            default = "protect"
        value = stored.get(key, default)
        if isinstance(default, bool):
            config[key] = value if isinstance(value, bool) else default
        elif key == "suggest_only_rules":
            config[key] = value if isinstance(value, list) else []
        elif key == "mode":
            config[key] = value if value in ("detect", "protect") else default
        elif key == "min_severity":
            config[key] = value if value in SEVERITIES else default
        elif isinstance(default, int) and not isinstance(default, bool):
            low, high = INT_RANGES[key]
            try:
                config[key] = max(low, min(high, int(value)))
            except (TypeError, ValueError):
                config[key] = default
    if settings.ai_disabled:
        config["enabled"] = False
    return config


def save_config(tenant_id: str, patch: Any, actor: str) -> dict[str, Any]:
    if not isinstance(patch, dict) or not patch:
        raise ValueError("config patch must be a non-empty object")
    config = get_config(tenant_id)
    for key, value in patch.items():
        if key not in DEFAULT_CONFIG:
            raise ValueError(f"unknown AI automation setting '{key}'")
        if key in BOOL_KEYS:
            if not isinstance(value, bool):
                raise ValueError(f"{key} must be true or false")
        elif key == "suggest_only_rules":
            if (not isinstance(value, list) or len(value) > 1000 or
                    any(not isinstance(item, str) or not 1 <= len(item) <= 160 for item in value)):
                raise ValueError("Expected a list of rule keys")
            value = sorted(set(value))
        elif key == "mode":
            if value not in ("detect", "protect"):
                raise ValueError("mode must be detect or protect")
        elif key == "min_severity":
            if value not in SEVERITIES:
                raise ValueError("min_severity must be informational, low, medium, high, or critical")
        elif key in INT_RANGES:
            if type(value) is not int:
                raise ValueError(f"{key} must be an integer")
            low, high = INT_RANGES[key]
            if not low <= value <= high:
                raise ValueError(f"{key} must be between {low} and {high}")
        config[key] = value
    _save_setting(tenant_id, "ai_automation_config", config)
    audit(tenant_id, actor, "ai.automation.config", detail=patch)
    return config


# ------------------------------------------------------------------ helpers
def _is_local_endpoint() -> bool:
    try:
        parsed = urlparse(ai_runtime.endpoint())
        if (parsed.scheme not in ("http", "https") or parsed.username is not None
                or parsed.port == 0 or parsed.query or parsed.fragment or "%" in parsed.netloc):
            return False
    except ValueError:
        return False
    host = (parsed.hostname or "").lower()
    if host in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _text(value: Any, limit: int) -> str:
    return str(value if value is not None else "").strip()[:limit]


def _get_path(obj: Any, path: str) -> Any:
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _linked_events(tenant_id: str, alert_id: str) -> list[dict[str, Any]]:
    rows = get_db().query(
        "SELECT e.normalized_json, e.raw_json, e.event_type FROM alert_events ae"
        " JOIN events e ON CAST(e.id AS TEXT) = ae.event_id"
        " WHERE e.tenant_id=? AND ae.alert_id=? ORDER BY e.id DESC LIMIT ?",
        (tenant_id, alert_id, EVENT_LIMIT))
    out = []
    for row in rows:
        out.append({"event_type": row.get("event_type"),
                    "normalized": unj(row.get("normalized_json"), {}),
                    "raw": unj(row.get("raw_json"), {})})
    return out


def _target(value: Any, limit: int) -> str:
    # Truncation could select an entirely different asset or identity.
    text = value.strip() if isinstance(value, str) else ""
    return text if len(text) <= limit else ""


def _clean_ip(value: Any, *, allow_private: bool) -> str | None:
    text = _target(value, 64)
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.scope_id:
            return None
        addr = addr.ipv4_mapped or addr
    if addr.is_link_local or addr.is_loopback or addr.is_unspecified or addr.is_multicast:
        return None
    if not allow_private and not addr.is_global:
        return None
    return str(addr)


def _clean_domain(value: Any, asset_hosts: set[str]) -> str | None:
    text = _target(value, 255).lower().rstrip(".")
    if not text or len(text) < 4 or "." not in text or " " in text:
        return None
    if text.startswith(".") or ".." in text or IP_RE.fullmatch(text):
        return None
    if not defense.HOST_RE.fullmatch(text):
        return None
    if text.split(".")[-1].isdigit() or any(
            not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in text.split(".")):
        return None
    if text in ("localhost",) or text.endswith((".local", ".internal", ".localhost")):
        return None
    if text in asset_hosts:
        return None
    return text


def _clean_email(value: Any) -> str | None:
    text = _target(value, 200).lower().strip("<>.,;\"'")
    if not text or not defense.EMAIL_RE.match(text):
        return None
    return text


def _clean_hash(value: Any) -> str | None:
    text = _target(value, 128).strip().lower()
    return text if HASH_RE.fullmatch(text) else None


def extract_indicators(tenant_id: str, alert: dict[str, Any], events: list[dict[str, Any]],
                       config: dict[str, Any]) -> dict[str, list[str]]:
    """Extract validated indicators from the alert entity and its linked events."""
    allow_private = bool(config.get("allow_private_ips"))
    response = get_db()
    asset_hosts = {str(row["hostname"]).lower().rstrip(".") for row in response.query(
        "SELECT hostname FROM assets WHERE tenant_id=?", (tenant_id,)) if row.get("hostname")}
    sets: dict[str, set[str]] = {"ips": set(), "domains": set(), "emails": set(), "hashes": set(),
                                 "hosts": set(), "users": set()}

    def add_ip(value: Any) -> None:
        ip = _clean_ip(value, allow_private=allow_private)
        if ip:
            sets["ips"].add(ip)

    def add_domain(value: Any) -> None:
        domain = _clean_domain(value, asset_hosts)
        if domain:
            sets["domains"].add(domain)

    def add_email(value: Any) -> None:
        email = _clean_email(value)
        if email:
            sets["emails"].add(email)

    def add_hash(value: Any) -> None:
        digest = _clean_hash(value)
        if digest:
            sets["hashes"].add(digest)

    def add_host(value: Any) -> None:
        host = _target(value, 120)
        if host and defense.HOST_RE.fullmatch(host):
            sets["hosts"].add(host)

    def add_user(value: Any) -> None:
        user = _target(value, 120)
        if user and defense.HANDLE_RE.fullmatch(user):
            sets["users"].add(user)

    def from_text(text: Any) -> None:
        value = _text(text, 4000)
        if not value:
            return
        for found in URL_RE.findall(value):
            try:
                parsed = urlparse(found)
                host = parsed.hostname
                if parsed.port == 0:
                    continue
            except ValueError:
                continue
            if not host:
                continue
            if IP_RE.fullmatch(host):
                add_ip(host)
            else:
                add_domain(host)

    entity = alert["entity"] if isinstance(alert.get("entity"), dict) else {}
    add_host(entity.get("host"))
    add_user(entity.get("user"))
    add_ip(entity.get("ip"))
    for extra in ("domains", "emails", "hashes"):
        values = entity.get(extra)
        if isinstance(values, list):
            for value in values[:20]:
                {"domains": add_domain, "emails": add_email, "hashes": add_hash}[extra](value)
    if entity.get("domain"):
        add_domain(entity.get("domain"))
    if entity.get("email"):
        add_email(entity.get("email"))
    if entity.get("sha256") or entity.get("hash"):
        add_hash(entity.get("sha256") or entity.get("hash"))

    for event in events:
        normalized = event["normalized"] if isinstance(event.get("normalized"), dict) else {}
        raw = event["raw"] if isinstance(event.get("raw"), dict) else {}
        add_ip(_get_path(normalized, "source.ip"))
        add_host(_get_path(normalized, "host.name"))
        add_user(_get_path(normalized, "user.name"))
        add_domain(_get_path(normalized, "dns.question.name"))
        add_hash(_get_path(normalized, "file.hash.sha256"))
        add_hash(_get_path(normalized, "process.hash.sha256"))
        add_hash(_get_path(normalized, "file.hash.md5"))
        url = _get_path(normalized, "url.full")
        if url:
            from_text(url)
        command = _get_path(normalized, "process.command_line")
        if command:
            from_text(command)
        # Raw payload fields used by email, URL, and network checks.
        add_ip(raw.get("src_ip") or raw.get("source_ip"))
        add_host(raw.get("hostname") or raw.get("host"))
        add_user(raw.get("username") or raw.get("user"))
        add_domain(raw.get("domain"))
        add_hash(raw.get("sha256") or raw.get("hash"))
        for key in ("url", "command", "cmdline"):
            if raw.get(key):
                from_text(raw.get(key))
        for key in ("sender", "from", "mail_from"):
            if raw.get(key):
                add_email(raw.get(key))
        raw_email = raw.get("email")
        if isinstance(raw_email, dict):
            for key in ("sender", "from", "mail_from"):
                add_email(raw_email.get(key))
        elif isinstance(raw_email, str):
            add_email(raw_email)
        dns_obj = raw.get("dns")
        if isinstance(dns_obj, dict):
            add_domain((dns_obj.get("question") or {}).get("name") if isinstance(dns_obj.get("question"), dict) else dns_obj.get("name"))
        if raw.get("query"):
            add_domain(raw.get("query"))

    return {key: sorted(values)[:50] for key, values in sets.items()}


def _severity_rank(value: Any) -> int:
    return SEVERITY_RANK.get(str(value or "").lower(), 0)


def _load_alert(tenant_id: str, alert_id: str) -> dict[str, Any] | None:
    row = get_db().one("SELECT * FROM alerts WHERE tenant_id=? AND id=?", (tenant_id, alert_id))
    if not row:
        return None
    alert = dict(row)
    alert["entity"] = unj(alert.get("entity_json"), {})
    alert["risk_breakdown"] = unj(alert.get("risk_breakdown_json"), {})
    alert["attack"] = unj(alert.get("attack_json"), [])
    return alert


def _iso_now() -> str:
    return utcnow()


# ------------------------------------------------------------------ containment actions
def _open_case(tenant_id: str, alert: dict[str, Any], actions: list[dict[str, Any]],
               actor: str) -> dict[str, Any]:
    db = get_db()
    with db.tx() as conn:
        from .safeguards import lock, reserve
        lock(conn)
        title = f"AI containment: {_text(alert.get('title'), 170)}"[:200]
        existing = db.one(
            "SELECT i.id, i.case_no FROM incidents i JOIN incident_alerts ia ON ia.incident_id=i.id"
            " WHERE i.tenant_id=? AND ia.alert_id=? AND i.title LIKE 'AI containment:%' LIMIT 1",
            (tenant_id, alert["id"]))
        if existing:
            return {"action": "case_linked", "target": existing["case_no"],
                    "incident_id": existing["id"], "case_no": existing["case_no"]}
        if not reserve(conn,tenant_id,alert["rule_key"],"open_case",alert["id"]):
            return {"action":"propose_open_case","target":alert["id"]}
        from .soar import create_case_in_transaction
        severity = alert.get("severity") if alert.get("severity") in SEVERITIES else "high"
        if _severity_rank(severity) < _severity_rank("medium"):
            severity = "medium"
        action_text = ", ".join(f"{a.get('action')} {a.get('target', '')}".strip() for a in actions)[:500] or "detect"
        summary = (f"Opened automatically by local AI automation for alert {alert.get('rule_key')} "
                   f"({_text(alert.get('title'), 120)}, risk {alert.get('risk_score')}). Actions: {action_text}.")
        result = create_case_in_transaction(
            conn, tenant_id, {"title": title, "severity": severity},
            {"alert_id": alert["id"]}, summary[:1000])
        inc_id, case_no = result["incident_id"], result["case_no"]
        conn.execute("INSERT INTO timeline (id, tenant_id, incident_id, kind, message, actor, created_at)"
                   " VALUES (?,?,?,?,?,?,?)",
                   (str(uuid.uuid4()), tenant_id, inc_id, "created",
                    "Case opened by the local AI automation engine", actor, _iso_now()))
        audit(tenant_id, actor, "incident.create", target=inc_id, detail={"case": case_no, "alert": alert["id"]}, transaction=conn)
        return {"action": "open_case", "target": case_no, "incident_id": inc_id, "case_no": case_no}


def _watch_decisions(tenant_id, alert, mode, actions):
    """Escalate evidence of policy drift without sending it back to automation."""
    from .pipeline import fuse_alert
    from .signals import match
    db = get_db()
    recent = db.query(
        "SELECT d.actions_json, a.confidence FROM ai_decisions d JOIN alerts a"
        " ON a.id=d.alert_id AND a.tenant_id=d.tenant_id"
        " WHERE d.tenant_id=? AND d.ts>=strftime('%Y-%m-%dT%H:%M:%SZ','now','-5 minutes')"
        " AND d.mode='protect' ORDER BY d.ts DESC, d.rowid DESC LIMIT 100", (tenant_id,))
    opened = [r for r in recent if any(x.get("action") == "open_case"
              for x in unj(r["actions_json"], []))]
    reason = ""
    allowed = {"would_block_ip", "would_block_domain", "would_block_email", "would_block_hash",
               "would_disable_user", "would_isolate_host"}
    if mode == "protect":
        allowed = {a.replace("would_", "propose_") for a in allowed} | {"open_case", "case_linked", "propose_open_case"}
    if any(a.get("action") not in allowed for a in actions):
        reason = "Recorded action outside the permitted mode"
    elif any(a.get("action") == "open_case" for a in actions):
        if len(opened) >= 10:
            reason = "At least ten automatic cases in five minutes"
        elif sum((r["confidence"] or 0) < 0.8 for r in opened) >= 3:
            reason = "Three or more automatic cases below 80% alert confidence in five minutes"
    if not reason:
        return
    row = db.one("SELECT e.id,e.normalized_json FROM alert_events l JOIN events e"
                 " ON e.id=CAST(l.event_id AS INTEGER) WHERE l.alert_id=? AND e.tenant_id=?"
                 " ORDER BY e.id DESC LIMIT 1", (alert["id"], tenant_id))
    audit(tenant_id, "oversight", "ai.automation.anomaly", target=alert["id"], detail={"reason": reason})
    if row:
        event = unj(row["normalized_json"], {})
        signal = match(event, "ai-misbehavior", "AI misbehavior", reason,
                       {"reason": reason}, "high")
        fuse_alert(tenant_id, signal, event, row["id"])


def _record_decision(tenant_id: str, alert: dict[str, Any], config: dict[str, Any], decision: str,
                     indicators: dict[str, list[str]], actions: list[dict[str, Any]],
                     summary: str, model: str | None, model_assessment: str | None,
                     actor: str, status: str = "done") -> dict[str, Any]:
    decision_id = str(uuid.uuid4())
    db = get_db()
    db.execute(
        "INSERT INTO ai_decisions (id, tenant_id, ts, alert_id, mode, decision, risk_score, model,"
        " assessment, summary, indicators_json, actions_json, status, actor, created_at)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (decision_id, tenant_id, _iso_now(), alert.get("id"), config.get("mode", "detect"),
         decision, float(alert.get("risk_score") or 0), model, model_assessment, summary[:2000],
         j(indicators), j(actions), status, actor, _iso_now()))
    audit(tenant_id, actor, "ai.automation.decision", target=alert.get("id"),
          detail={"decision": decision, "mode": config.get("mode"), "alert_rule": alert.get("rule_key"),
                  "actions": [a.get("action") for a in actions], "status": status, "model": model})
    _watch_decisions(tenant_id, alert, config.get("mode"), actions)
    return {"id": decision_id, "alert_id": alert.get("id"), "mode": config.get("mode"),
            "decision": decision, "risk_score": float(alert.get("risk_score") or 0),
            "summary": summary, "indicators": indicators, "actions": actions,
            "model": model, "model_assessment": model_assessment, "status": status,
            "ts": _iso_now(), "actor": actor}


def _model_assessment(tenant_id: str, alert: dict[str, Any], indicators: dict[str, list[str]],
                      planned: list[dict[str, Any]], config: dict[str, Any]) -> tuple[str | None, str | None]:
    if not config.get("use_model"):
        return None, None
    model = _tenant_model(tenant_id) or settings.llm_model
    if not model:
        return None, None
    try:
        result = ai_runtime.run_task("automation_analysis", {
            "alert": {"title": alert.get("title"), "rule_key": alert.get("rule_key"),
                      "severity": alert.get("severity"), "risk_score": alert.get("risk_score"),
                      "entity": alert.get("entity"), "attack": alert.get("attack"),
                      "explanation": _text(alert.get("explanation"), 800)},
            "indicators": indicators, "planned_actions": planned, "mode": config.get("mode"),
        }, model=model)
    except Exception:
        return model, None
    if result.get("fallback") or not result.get("ok"):
        return None, None
    gate = result.get("guardrail") or {}
    content = _text(result.get("content"), 1200) if gate.get("verdict") != "block" else None
    return (result.get("model") or model), content


# ------------------------------------------------------------------ evaluation
def evaluate_alert(tenant_id: str, alert_id: str, actor: str = "ai-automation", *, force: bool = False) -> dict[str, Any]:
    config = get_config(tenant_id)
    if not config.get("enabled", True):
        return {"alert_id": alert_id, "skipped": True, "reason": "AI automation is disabled"}
    alert = _load_alert(tenant_id, alert_id)
    if not alert:
        raise ValueError("alert not found")
    db = get_db()
    # These sensors own their response policy. Independent case creation here
    # would bypass a disabled sensor response or open a second case for one hit.
    if db.one(
        "SELECT 1 FROM alert_events ae JOIN events e ON e.id=CAST(ae.event_id AS INTEGER) "
        "WHERE ae.alert_id=? AND e.tenant_id=? AND ("
        "json_extract(e.normalized_json,'$.provenance.verdict') IN ('block','review') "
        "OR (e.source='honeypot' AND e.event_type='honeypot_hit') "
        "OR (e.source='deception' AND e.event_type='honeytoken_access')) LIMIT 1",
        (alert_id, tenant_id),
    ):
        config = {**config, "mode": "detect", "use_model": False}
    deployed = settings.deployment != "training"
    if (str(alert.get("rule_key","")).startswith("signal-") or alert.get("rule_key") in config.get("suggest_only_rules", [])
            or (deployed and not 0.8 <= (alert.get("confidence") or 0) <= 1)):
        config = {**config, "mode": "detect"}
    existing = db.one("SELECT * FROM ai_decisions WHERE tenant_id=? AND alert_id=? ORDER BY ts DESC, rowid DESC LIMIT 1",
                      (tenant_id, alert_id))
    if alert.get("rule_key") == "signal-ai-misbehavior":
        return {"alert_id": alert_id, "skipped": True, "reason": "Independent analyst review only"}
    if alert["status"] not in ("new", "triaged", "investigating"):
        return {"alert_id": alert_id, "skipped": True, "reason": "alert is inactive"}
    if (existing and not force and existing["mode"] == config["mode"]
            and existing["status"] == "done"):
        return {"alert_id": alert_id, "skipped": True, "reason": "alert already evaluated in this mode",
                "decision": existing.get("decision")}
    severity = str(alert.get("severity") or "").lower()
    try:
        risk_score = float(alert.get("risk_score") or 0)
    except (TypeError, ValueError):
        risk_score = 0.0
    qualifies = (_severity_rank(severity) >= _severity_rank(config["min_severity"]) or
                 risk_score >= float(config["min_risk"]))
    if not qualifies:
        if force or not existing or existing["decision"] != "below_threshold":
            _record_decision(tenant_id, alert, config, "below_threshold", {}, [],
                             "No action. Alert severity and risk are below policy thresholds.",
                             None, None, actor, status="skipped")
        return {"alert_id": alert_id, "ignored": True, "reason": "below AI automation threshold",
                "severity": severity, "risk_score": risk_score}

    events = _linked_events(tenant_id, alert_id)
    indicators = extract_indicators(tenant_id, alert, events, config)
    protect = config.get("mode") == "protect"
    planned: list[dict[str, Any]] = []
    actions: list[dict[str, Any]] = []
    for flag, group, action in (
        ("block_ips", "ips", "block_ip"), ("block_domains", "domains", "block_domain"),
        ("block_emails", "emails", "block_email"), ("block_hashes", "hashes", "block_hash"),
        ("isolate_hosts", "hosts", "isolate_host"), ("disable_users", "users", "disable_user"),
    ):
        if config[flag]:
            planned.extend({"action": action if protect else "would_" + action, "target": target}
                           for target in indicators[group])
    if not protect:
        actions = planned

    model = assessment = None
    if not config["local_only"] or _is_local_endpoint():
        model, assessment = _model_assessment(tenant_id, alert, indicators, planned[:30], config)
    elif protect:
        summary = ("Protection skipped: AI automation requires a local AI endpoint on loopback when "
                   "local_only is on. Change NYX4R4_OLLAMA_URL to localhost or turn local_only off.")
        defense.record_action(tenant_id, kind="ai_automation", action="skipped", source="ai-automation",
                              target=_text(alert.get("title"), 200), auto=True, status="skipped",
                              reason=summary, detail={"alert_id": alert_id, "mode": "protect"}, actor=actor)
        return _record_decision(tenant_id, alert, config, "skipped_local_only", indicators, [], summary,
                                model, assessment, actor, status="skipped")

    if protect:
        # A slow model call can outlive the admin grant or the alert.
        current = _load_alert(tenant_id, alert_id)
        if config != get_config(tenant_id) or current != alert:
            _record_decision(tenant_id, alert, config, "policy_changed", {}, [],
                             "No action. Policy or alert changed during evaluation.", None, None,
                             actor, status="skipped")
            return {"alert_id": alert_id, "skipped": True, "reason": "policy or alert changed"}
        actions = [{"action": "propose_" + entry["action"], "target": entry["target"]} for entry in planned]
        if config.get("open_case"):
            case = _open_case(tenant_id, alert, actions, actor)
            actions.append(case)
        decision = "review_required" if planned or any(a["action"]=="propose_open_case" for a in actions) else "observed"
        if actions:
            parts = [f"{a['action']} {a.get('target', a.get('case_no', ''))}".strip() for a in actions]
            summary = (f"AI automation {decision} alert {alert.get('rule_key')} "
                       f"({_text(alert.get('title'), 120)}, risk {risk_score:.0f}): " + "; ".join(parts))[:1800]
        else:
            summary = (f"AI automation evaluated alert {alert.get('rule_key')} "
                       f"({_text(alert.get('title'), 120)}, risk {risk_score:.0f}); no new action was needed.")
        defense.record_action(tenant_id, kind="ai_automation",
                              action="review_required" if actions else "observed", source="ai-automation",
                              target=_text(alert.get("title"), 200), auto=True,
                              reason=summary[:300],
                              detail={"alert_id": alert_id, "actions": actions,
                                      "indicators": indicators, "mode": "protect"}, actor=actor)
    else:
        decision = "detected"
        targets = ", ".join(f"{a['action']} {a['target']}" for a in planned[:12])
        summary = (f"AI automation detected alert {alert.get('rule_key')} "
                   f"({_text(alert.get('title'), 120)}, risk {risk_score:.0f}, severity {severity}). "
                   f"Proposed for human review: {targets or 'no validated indicators found'}.")[:1800]
        defense.record_action(tenant_id, kind="ai_automation", action="detected", source="ai-automation",
                              target=_text(alert.get("title"), 200), auto=True, reason=summary[:300],
                              detail={"alert_id": alert_id, "recommended": planned, "mode": "detect"},
                              actor=actor)
    if assessment:
        summary = (summary + "\nLocal AI review: " + assessment)[:1900]
    return _record_decision(tenant_id, alert, config, decision, indicators, actions, summary,
                            model, assessment, actor)


def maybe_auto_evaluate(tenant_id: str, alert_id: str) -> dict[str, Any] | None:
    """Called after a new alert is created. Failures never block ingest."""
    try:
        config = get_config(tenant_id)
        if not config.get("enabled", True):
            return None
        return evaluate_alert(tenant_id, alert_id, actor="ai-automation")
    except Exception:
        logging.getLogger(__name__).exception("Automation failed for alert %s", alert_id)
        return None


def run_now(tenant_id: str, actor: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    if payload is None:
        payload = {}
    if not isinstance(payload, dict) or payload.keys() - {"alert_id", "force"}:
        raise ValueError("expected only alert_id and force")
    if "force" in payload and not isinstance(payload["force"], bool):
        raise ValueError("force must be true or false")
    if "alert_id" in payload:
        value = payload["alert_id"]
        if not isinstance(value, str) or not value.strip() or len(value) > 80:
            raise ValueError("invalid alert_id")
    config = get_config(tenant_id)
    if not config.get("enabled", True):
        return {"ok": False, "enabled": False, "reason": "AI automation is disabled",
                "evaluated": 0, "decisions": []}
    force = payload.get("force") is True
    alert_id = _text(payload.get("alert_id"), 80)
    db = get_db()
    if alert_id:
        alert_ids = [alert_id]
    else:
        limit = config.get("max_per_run", 20)
        # Rank eligible alerts before applying the limit. A previous decision
        # in another mode must not keep an alert out of the current batch.
        severities = SEVERITIES[_severity_rank(config["min_severity"]):]
        placeholders = ",".join("?" for _ in severities)
        rows = db.query(
            "SELECT a.id FROM alerts a WHERE a.tenant_id=? AND a.status IN ('new','triaged','investigating')"
            f" AND (a.risk_score >= ? OR lower(a.severity) IN ({placeholders}))"
            " ORDER BY CASE WHEN ? THEN 0 ELSE COALESCE(("
            " SELECT d.mode=? AND d.status='done' FROM ai_decisions d"
            " WHERE d.tenant_id=a.tenant_id AND d.alert_id=a.id"
            " ORDER BY d.ts DESC, d.rowid DESC LIMIT 1),0) END,"
            " a.risk_score DESC, a.last_seen DESC, a.id LIMIT ?",
            (tenant_id, config["min_risk"], *severities, force, config["mode"], limit))
        alert_ids = [row["id"] for row in rows]
    decisions: list[dict[str, Any]] = []
    evaluated = contained = detected = skipped = ignored = 0
    for aid in alert_ids:
        result = evaluate_alert(tenant_id, aid, actor=actor, force=force)
        if result.get("ignored"):
            ignored += 1
            continue
        if result.get("skipped"):
            skipped += 1
            decisions.append(result)
            continue
        evaluated += 1
        if result.get("decision") == "contained":
            contained += 1
        elif result.get("decision") == "detected":
            detected += 1
        decisions.append(result)
    audit(tenant_id, actor, "ai.automation.run",
          detail={"evaluated": evaluated, "contained": contained, "detected": detected,
                  "skipped": skipped, "ignored": ignored, "mode": config.get("mode")})
    return {"ok": True, "enabled": True, "mode": config.get("mode"), "evaluated": evaluated,
            "contained": contained, "detected": detected, "skipped": skipped, "ignored": ignored,
            "decisions": decisions}


def list_decisions(tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
    rows = get_db().query(
        "SELECT * FROM ai_decisions WHERE tenant_id=? ORDER BY ts DESC, rowid DESC LIMIT ?",
        (tenant_id, max(1, min(limit, 500))))
    out = []
    for row in rows:
        item = dict(row)
        item["indicators"] = unj(item.pop("indicators_json", "{}"), {})
        item["actions"] = unj(item.pop("actions_json", "[]"), [])
        item["model_assessment"] = item.pop("assessment", None)
        item["risk_score"] = float(item.get("risk_score") or 0)
        out.append(item)
    return out


def overview(tenant_id: str) -> dict[str, Any]:
    config = get_config(tenant_id)
    db = get_db()
    stats = db.one(
        "SELECT COUNT(*) AS total,"
        " SUM(CASE WHEN decision='contained' THEN 1 ELSE 0 END) AS contained,"
        " SUM(CASE WHEN decision='review_required' THEN 1 ELSE 0 END) AS review_required,"
        " SUM(CASE WHEN decision='detected' THEN 1 ELSE 0 END) AS detected,"
        " SUM(CASE WHEN decision='observed' THEN 1 ELSE 0 END) AS observed,"
        " SUM(CASE WHEN decision='skipped_local_only' THEN 1 ELSE 0 END) AS skipped"
        " FROM ai_decisions WHERE tenant_id=?", (tenant_id,)) or {}
    actions = defense.list_actions(tenant_id, 100)
    recent_actions = [a for a in actions if a.get("kind") == "ai_automation"][:20]
    model = _tenant_model(tenant_id) or settings.llm_model or ""
    return {
        "config": config,
        "privileges": list(ACTION_PRIVILEGES),
        "mode_note": ("Protect can open a case and propose containment. "
                      "Detect records recommendations only."),
        "endpoint": ai_runtime.endpoint(),
        "local_endpoint": _is_local_endpoint(),
        "model": model or None,
        "stats": {"review_required": int(stats.get("review_required") or 0),
                  "total": int(stats.get("total") or 0), "contained": int(stats.get("contained") or 0),
                  "detected": int(stats.get("detected") or 0), "observed": int(stats.get("observed") or 0),
                  "skipped": int(stats.get("skipped") or 0)},
        "decisions": list_decisions(tenant_id, 30),
        "recent_actions": recent_actions,
        "note": ("Local AI automation uses bounded server-side rules and validated indicators. Model text "
                 "is advisory and never selects targets or actions."),
    }
