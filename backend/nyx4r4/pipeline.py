"""Ingestion → normalize → enrich → detect → fuse.

Order and guarantees follow the specification (Part III, section 11):
raw event is preserved before normalization, enrichment is best-effort, and a
failed enrichment or detection never loses the event. Backpressure is explicit:
when the bounded queue is full the request is rejected with 429 and the drop is
counted, never silently ignored.
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
import uuid
from datetime import datetime, timezone
from typing import Any

from .db import get_db, j, unj
from .detection import engine_for
from .models import LEVEL_RANK
from .risk import compute, severity_from_score
from .security import audit, utcnow

# ---------------------------------------------------------------- metrics
class Metrics:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.ingested = 0
        self.dropped = 0
        self.syslog_queue_depth = 0
        self.syslog_queue_capacity = 0
        self.syslog_drops = dict.fromkeys(("unknown_source", "oversize", "malformed", "queue_full",
                                         "connections", "inactive_tenant", "ingest_error"), 0)
        self.alerts_created = 0
        self.alerts_grouped = 0
        self.queue_depth = 0
        self.detection_errors = 0

    def drop_syslog(self, reason: str) -> None:
        with self._lock:
            self.syslog_drops[reason] += 1
            self.dropped += 1

    def bump(self, name: str, by: int = 1) -> None:
        with self._lock:
            setattr(self, name, getattr(self, name) + by)

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return {
                "ingested": self.ingested,
                "dropped": self.dropped,
                "syslog_queue_depth": self.syslog_queue_depth,
                "syslog_queue_capacity": self.syslog_queue_capacity,
                **{f"syslog_dropped_{k}": v for k, v in self.syslog_drops.items()},
                "alerts_created": self.alerts_created,
                "alerts_grouped": self.alerts_grouped,
                "queue_depth": self.queue_depth,
                "detection_errors": self.detection_errors,
            }


metrics = Metrics()
_queue_lock = threading.Lock()
_in_flight = 0


def queue_slot(limit: int) -> bool:
    global _in_flight
    with _queue_lock:
        if _in_flight >= limit:
            metrics.bump("dropped")
            return False
        _in_flight += 1
        metrics.queue_depth = _in_flight
        return True


def queue_release() -> None:
    global _in_flight
    with _queue_lock:
        _in_flight = max(0, _in_flight - 1)
        metrics.queue_depth = _in_flight


# ---------------------------------------------------------------- normalization
FIELD_MAP = {
    "host.name": ("host", "name"),
    "host.os": ("host", "os"),
    "user.name": ("user", "name"),
    "process.name": ("process", "name"),
    "process.pid": ("process", "pid"),
    "process.parent.name": ("process", "parent", "name"),
    "process.command_line": ("process", "command_line"),
    "process.hash.sha256": ("process", "hash", "sha256"),
    "file.path": ("file", "path"),
    "file.name": ("file", "name"),
    "file.hash.sha256": ("file", "hash", "sha256"),
    "source.ip": ("source", "ip"),
    "source.port": ("source", "port"),
    "destination.ip": ("destination", "ip"),
    "destination.port": ("destination", "port"),
    "dns.question.name": ("dns", "question", "name"),
    "url.full": ("url", "full"),
    "event.action": ("event", "action"),
    "event.category": ("event", "category"),
    "event.outcome": ("event", "outcome"),
    "registry.path": ("registry", "path"),
    "cloud.provider": ("cloud", "provider"),
    "cloud.account.id": ("cloud", "account", "id"),
}

ALIASES = {
    "Computer": "host.name", "Image": "process.name", "CommandLine": "process.command_line",
    "ParentImage": "process.parent.name", "ProcessId": "process.pid", "User": "user.name",
    "SourceIp": "source.ip", "SourcePort": "source.port", "DestinationIp": "destination.ip", "DestinationPort": "destination.port",
    "TargetFilename": "file.path", "target_path": "file.path", "auid": "user.name", "comm": "process.name",
    "host": "host.name", "hostname": "host.name", "computer": "host.name",
    "user": "user.name", "username": "user.name", "account": "user.name",
    "process": "process.name", "image": "process.name", "exe": "process.name",
    "command": "process.command_line", "cmdline": "process.command_line",
    "parent_process": "process.parent.name", "parent": "process.parent.name", "ppid_name": "process.parent.name",
    "path": "file.path", "file": "file.path",
    "src_ip": "source.ip", "source_ip": "source.ip", "srcip": "source.ip",
    "dst_ip": "destination.ip", "dest_ip": "destination.ip",
    "dns": "dns.question.name", "query": "dns.question.name",
    "action": "event.action", "category": "event.category",
    "sha256": "file.hash.sha256", "hash": "file.hash.sha256",
    "url": "url.full", "registry": "registry.path",
    "provider": "cloud.provider",
}


def _set_path(target: dict[str, Any], dotted: str, value: Any) -> None:
    parts = dotted.split(".")
    cur = target
    for part in parts[:-1]:
        nxt = cur.get(part)
        if not isinstance(nxt, dict):
            nxt = {}
            cur[part] = nxt
        cur = nxt
    cur[parts[-1]] = value


def _lookup_flat(raw: dict[str, Any], dotted: str) -> Any:
    if dotted in raw:
        return raw[dotted]
    cur: Any = raw
    for part in dotted.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _scalar(value: Any) -> Any:
    """ECS fields hold scalars. Structured raw values stay in the raw payload only."""
    if isinstance(value, (str, int, float, bool)):
        return value[:4000] if isinstance(value, str) else value
    return None


def normalize(raw: dict[str, Any], source: str, event_type: str, ts: str) -> dict[str, Any]:
    """Map to an ECS-style view while keeping the raw payload untouched."""
    event: dict[str, Any] = {}
    for dotted in FIELD_MAP:
        value = _scalar(_lookup_flat(raw, dotted))
        if value not in (None, ""):
            _set_path(event, dotted, value)
    for alias, dotted in ALIASES.items():
        if alias in raw and _lookup_flat(event, dotted) in (None, ""):
            value = _scalar(raw[alias])
            if value not in (None, ""):
                _set_path(event, dotted, value)
    _set_path(event, "event.kind", "event")
    _set_path(event, "event.source", source)
    _set_path(event, "event.type", event_type)
    if _lookup_flat(event, "event.category") in (None, ""):
        category = derive_category(event_type, raw)
        _set_path(event, "event.category", category)
    if event_type in ("syslog", "generic", "custom", "log"):
        from .log_profiles import profile
        parsed = profile(raw.get("message"))
        if parsed:
            event["log_profile"] = parsed
            forwarded = source == "syslog" and event_type == "syslog"
            if forwarded:
                event["observer"] = {"ip": raw.get("source_ip")}
            for key, path in (("src", "source.ip"), ("dst", "destination.ip"), ("action", "event.action")):
                if key in parsed and (_lookup_flat(event, path) in (None, "") or (key == "src" and forwarded)):
                    _set_path(event, path, parsed[key])
    event["@timestamp"] = ts
    event["raw"] = raw
    return event


def derive_category(event_type: str, raw: dict[str, Any]) -> str:
    et = (event_type or "").lower()
    if "process" in et:
        return "process"
    if "auth" in et or "login" in et:
        return "authentication"
    if "file" in et or "fim" in et:
        return "file"
    if "network" in et or "dns" in et:
        return "network"
    if "registry" in et:
        return "registry"
    if "ai" in et or "mcp" in et or "prompt" in et:
        return "ai"
    source = raw.get("source")
    if isinstance(source, dict) and source.get("ip"):
        return "network"
    return "unknown"


def _event_id(source: str, raw: dict[str, Any], ts: str) -> str:
    digest = hashlib.sha256((source + ts + json.dumps(raw, sort_keys=True, default=str)).encode()).hexdigest()
    return digest[:32]


def ingest_event(tenant_id: str, source: str, payload: dict[str, Any], *, actor: str | None = None) -> dict[str, Any]:
    db = get_db()
    source = str(source or "api")[:120]
    ts_raw = payload.get("ts")
    ts = str(ts_raw)[:64] if ts_raw not in (None, "") else utcnow()
    event_type = str(payload.get("event_type") or "generic")[:120]
    try:
        severity = int(payload.get("severity") or 0)
    except (TypeError, ValueError, OverflowError):
        severity = 0
    severity = max(0, min(severity, 10))
    raw = payload["data"] if isinstance(payload.get("data"), dict) else {
        k: v for k, v in payload.items() if k not in ("ts", "event_type", "severity", "source", "data")
    }
    raw = dict(raw)
    event_id = _event_id(source, raw, str(ts))
    normalized = normalize(raw, source, event_type, str(ts))
    from . import signals
    from .fingerprints import identify
    from .guardrail import analyze
    evidence = j(raw)
    verdict = analyze(evidence)["verdict"] if len(evidence)<=32768 else "review"
    normalized["provenance"] = {"trust":"untrusted","origin":"ingest","source":source,"verdict":verdict}
    tls = identify(raw)
    if tls:
        normalized["tls"] = tls

    with db.tx() as conn:
        asset_id = _enrich_asset(tenant_id, normalized, conn)
        if event_type == "ot_observation" and source in ("artifact:zeek_conn", "artifact:suricata_eve"):
            from .operations import mark_passive
            mark_passive(conn, tenant_id, asset_id, normalized, utcnow())
        identity_id = _enrich_identity(tenant_id, normalized, conn)
        if asset_id:
            normalized.setdefault("asset", {})["id"] = asset_id
        signals.enrich(tenant_id, normalized, conn, severity)
        cur = conn.execute(
            "INSERT INTO events (tenant_id, event_id, ts, ingest_at, source, event_type, category, severity,"
            " raw_json, normalized_json, asset_id, identity_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (tenant_id, event_id, str(ts), utcnow(), source, event_type,
             normalized.get("event", {}).get("category", "unknown"), severity,
             j(raw), j(normalized), asset_id, identity_id),
        )
        row_id = cur.lastrowid
        if row_id is None:
            raise RuntimeError("missing event row ID")

    metrics.bump("ingested")
    matches = _detect(tenant_id, normalized, row_id, event_id)
    audit(tenant_id, actor or f"source:{source}", "event.ingest", target=event_id, detail={
        "source": source, "event_type": event_type, "matches": len(matches)})
    return {
        "event_id": event_id,
        "row_id": row_id,
        "category": normalized.get("event", {}).get("category"),
        "matches": len(matches),
        "alerts": [m["alert_id"] for m in matches if m.get("alert_id")],
    }


def _detect(tenant_id: str, event: dict[str, Any], row_id: int, event_id: str) -> list[dict[str, Any]]:
    try:
        engine = engine_for(tenant_id)
        matches = engine.evaluate(event)
    except Exception:  # a bad rule must never stop ingestion
        metrics.bump("detection_errors")
        matches = []
    try:
        from .ueba import behavioral_matches
        matches += behavioral_matches(tenant_id, event, row_id)
    except Exception:
        metrics.bump("detection_errors")
    from .behavior import match as review_behavior
    signal = review_behavior(event)
    from .signals import assess
    try:
        for finding in assess(tenant_id,event,row_id):
            if finding["rule_key"] == "signal-scanner":
                specific = next((m for m in matches if m.get("data_source") == "scanner_finding"
                                 and m["rule_key"] in {"nyx-1246", "nyx-1247", "nyx-1248"}), None)
                if specific:
                    # Keep the rule, source rating and per-tool finding identity together.
                    specific["level"] = max((specific["level"], finding["level"]), key=lambda value: LEVEL_RANK.get(value, 0))
                    specific["description"] += " " + finding["description"]
                    specific["entity"] = {**specific["entity"], **finding["entity"]}
                    specific["dedup_key"] += "|" + finding["dedup_key"]
                    continue
            if signal and finding["rule_key"]=="signal-novel":
                signal["description"] += " Ensemble corroboration: " + finding["description"]
            else:
                matches.append(finding)
    except Exception:
        metrics.bump("detection_errors")
    if signal:
        matches.append(signal)
    from .watch import signal as watch_signal
    if event["event"]["type"] in ("agent_silent", "service_start", "service_stop", "dlp_observation"):
        monitored = watch_signal(tenant_id, event)
        if monitored:
            matches.append(monitored)
    results = []
    for match in matches:
        try:
            results.append(fuse_alert(tenant_id, match, event, row_id))
        except Exception:
            metrics.bump("detection_errors")
    if any(m.get("alert_id") for m in results):
        from .signals import corroborate
        try:
            related = corroborate(tenant_id, event, row_id)
            if related:
                results.append(fuse_alert(tenant_id, related, event, row_id))
        except Exception:
            metrics.bump("detection_errors")
    return results


# ---------------------------------------------------------------- enrichment
def _enrich_asset(tenant_id: str, event: dict[str, Any], conn) -> str | None:
    # The caller passes the event connection, so both lookups and the insert
    # commit with the event and share one lock.
    host = event.get("host", {}).get("name")
    ip = event.get("observer", {}).get("ip") or event.get("source", {}).get("ip") or event.get("destination", {}).get("ip")
    if host:
        # Check and insert under one lock so concurrent first-seen events cannot
        # create duplicate asset rows for the same host.
        row = conn.execute("SELECT id FROM assets WHERE tenant_id=? AND hostname=?", (tenant_id, host)).fetchone()
        if row:
            return row["id"]
        asset_id = str(uuid.uuid4())
        conn.execute(
            "INSERT INTO assets (id, tenant_id, hostname, ip, os, site, criticality, created_at, updated_at)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            (asset_id, tenant_id, host, ip, event.get("host", {}).get("os"), None, "medium", utcnow(), utcnow()),
        )
        return asset_id
    if ip:
        row = conn.execute("SELECT id FROM assets WHERE tenant_id=? AND ip=?", (tenant_id, ip)).fetchone()
        return row["id"] if row else None
    return None


def _enrich_identity(tenant_id: str, event: dict[str, Any], conn) -> str | None:
    username = event.get("user", {}).get("name")
    if not username:
        return None
    # The identity table has UNIQUE(tenant_id, username): make the lookup and
    # insert atomic, and tolerate a row created by another process.
    with conn:
        row = conn.execute("SELECT id FROM identities WHERE tenant_id=? AND username=?",
                           (tenant_id, username)).fetchone()
        if row:
            return row["id"]
        ident_id = str(uuid.uuid4())
        conn.execute(
            "INSERT OR IGNORE INTO identities (id, tenant_id, username, display_name, privilege, source, created_at, updated_at)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (ident_id, tenant_id, username, username, "unknown", "auto", utcnow(), utcnow()),
        )
        row = conn.execute("SELECT id FROM identities WHERE tenant_id=? AND username=?",
                           (tenant_id, username)).fetchone()
        return row["id"] if row else None


# ---------------------------------------------------------------- fusion
def _suppressed(tenant_id: str, rule_key: str, entity: dict[str, str]) -> bool:
    db = get_db()
    rows = db.query("SELECT * FROM suppressions WHERE tenant_id=? AND rule_key=?", (tenant_id, rule_key))
    now = utcnow()
    for row in rows:
        if row["expires_at"] and row["expires_at"] <= now:
            continue
        match = unj(row["match_json"], {})
        if not isinstance(match, dict):
            continue
        if not match:
            return True
        if all(str(entity.get(k, "")).lower() == str(v).lower() for k, v in match.items()):
            return True
    return False


def _ti_match(tenant_id: str, event: dict[str, Any]) -> bool:
    db = get_db()
    fields = {"tls.ja3":"ja3","tls.ja4":"ja4","source.ip": "ip", "destination.ip": "ip", "file.hash.sha256": "sha256",
              "process.hash.sha256": "sha256", "dns.question.name": "domain",
              "url.full": "url", "file.name": "filename"}
    now = utcnow()
    for path, kind in fields.items():
        value = _lookup_flat(event, path)
        if not isinstance(value, str) or not value:
            continue
        if kind in ("domain", "sha256"):
            query = ("SELECT id FROM indicators WHERE tenant_id=? AND ioc_type=? "
                     "AND lower(rtrim(value,'.'))=? AND (expires_at IS NULL OR expires_at > ?)")
            value = value.lower().rstrip(".") if kind == "domain" else value.lower()
        else:
            query = ("SELECT id FROM indicators WHERE tenant_id=? AND ioc_type=? "
                     "AND value=? AND (expires_at IS NULL OR expires_at > ?)")
        if db.one(query, (tenant_id, kind, value, now)):
            return True
    return False


def _asset_context(tenant_id: str, event: dict[str, Any]) -> tuple[str, str]:
    db = get_db()
    asset_id = (event.get("asset") or {}).get("id")
    if not asset_id:
        host = (event.get("host") or {}).get("name")
        ip = (event.get("source") or {}).get("ip")
        row = None
        if host:
            row = db.one("SELECT criticality, tags_json FROM assets WHERE tenant_id=? AND hostname=?", (tenant_id, host))
        if not row and ip:
            row = db.one("SELECT criticality, tags_json FROM assets WHERE tenant_id=? AND ip=?", (tenant_id, ip))
    else:
        row = db.one("SELECT criticality, tags_json FROM assets WHERE tenant_id=? AND id=?", (tenant_id, asset_id))
    if not row:
        return "unknown", "unknown"
    exposure = "unknown"
    try:
        tags = json.loads(row["tags_json"])
        if "internet" in tags:
            exposure = "internet"
        elif "dmz" in tags:
            exposure = "dmz"
    except (TypeError, ValueError):
        pass
    return row["criticality"], exposure


def _identity_context(tenant_id: str, event: dict[str, Any]) -> str:
    username = (event.get("user") or {}).get("name")
    if not username:
        return "unknown"
    db = get_db()
    row = db.one("SELECT privilege FROM identities WHERE tenant_id=? AND username=?", (tenant_id, username))
    return row["privilege"] if row else "unknown"


def fuse_alert(tenant_id: str, match: dict[str, Any], event: dict[str, Any], row_id: int) -> dict[str, Any]:
    db = get_db()
    entity = match["entity"]
    if _suppressed(tenant_id, match["rule_key"], entity):
        return {"alert_id": None, "suppressed": True}

    criticality, exposure = _asset_context(tenant_id, event)
    privilege = _identity_context(tenant_id, event)
    ti = _ti_match(tenant_id, event)
    risk = compute(
        level=match["level"],
        confidence=match["confidence"],
        asset_criticality=criticality,
        identity_privilege=privilege,
        threat_intel_match=ti,
        exposure=exposure,
        corroborating_signals=match.get("count", 1),
        count=match.get("count", 1),
    )
    # The alert explanation starts with why the rule or behavior fired, then the risk math.
    description = str(match.get("description") or "").strip()
    explanation = (f"{description} {risk['explanation']}" if description else risk["explanation"])
    risk["explanation"] = explanation
    risk["description"] = description
    risk["provenance"] = event.get("provenance", {"trust":"untrusted"})
    if event.get("tls"):
        risk["tls"] = event["tls"]
    if event.get("ensemble"):
        risk["ensemble"] = event["ensemble"]
    now = utcnow()
    # Deduplicate under one lock: concurrent events for the same rule and entity
    # must share one open alert and must not lose count updates.
    grouped = None
    with db.tx() as conn:
        existing = conn.execute(
            "SELECT * FROM alerts WHERE tenant_id=? AND dedup_key=? AND status NOT IN ('closed','resolved','false_positive')"
            " ORDER BY last_seen DESC LIMIT 1",
            (tenant_id, match["dedup_key"]),
        ).fetchone()
        if existing:
            new_count = int(existing["count"]) + 1
            confidence = match["confidence"]
            if float(existing["risk_score"]) > risk["score"]:
                risk = unj(existing["risk_breakdown_json"], risk)
                explanation = existing["explanation"]
                confidence = existing["confidence"]
            new_score = max(float(existing["risk_score"]), risk["score"])
            severity = max((existing["severity"], match["level"], severity_from_score(new_score)),
                           key=lambda level: LEVEL_RANK.get(level, 0))
            conn.execute(
                "UPDATE alerts SET count=?, last_seen=?, confidence=?, severity=?, risk_score=?, risk_breakdown_json=?, explanation=?, updated_at=?"
                " WHERE id=?",
                (new_count, now, confidence, severity, new_score, j(risk), explanation, now, existing["id"]),
            )
            conn.execute("INSERT OR IGNORE INTO alert_events (alert_id, event_id) VALUES (?,?)",
                         (existing["id"], str(row_id)))
            grouped = {"alert_id": existing["id"], "risk": risk, "grouped": True}
        else:
            alert_id = str(uuid.uuid4())
            title = match["name"]
            # Severity never drops below the rule author's level; a high score can raise it.
            band = severity_from_score(risk["score"])
            severity = match["level"] if LEVEL_RANK.get(match["level"], 0) >= LEVEL_RANK.get(band, 0) else band
            conn.execute(
                "INSERT INTO alerts (id, tenant_id, rule_key, title, severity, confidence, risk_score, risk_breakdown_json,"
                " explanation, status, dedup_key, count, first_seen, last_seen, entity_json, attack_json, created_at, updated_at)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (alert_id, tenant_id, match["rule_key"], title, severity, match["confidence"], risk["score"],
                 j(risk), explanation, "new", match["dedup_key"], int(match.get("count", 1)),
                 now, now, j(entity), j(match.get("attack", [])), now, now),
            )
            conn.execute("INSERT OR IGNORE INTO alert_events (alert_id, event_id) VALUES (?,?)",
                         (alert_id, str(row_id)))
    if grouped is not None:
        metrics.bump("alerts_grouped")
        # A grouped alert can rise above the automation threshold after more events.
        try:
            from .ai_automation import maybe_auto_evaluate
            maybe_auto_evaluate(tenant_id, grouped["alert_id"])
        except Exception:
            pass
        return grouped
    metrics.bump("alerts_created")
    _notify(tenant_id, alert_id, title, severity, risk["score"])
    audit(tenant_id, "detection-engine", "alert.create", target=alert_id, detail={
        "rule": match["rule_key"], "severity": severity, "risk": risk["score"]})
    # Local AI automation runs after the alert is stored. Failures never block ingest.
    try:
        from .ai_automation import maybe_auto_evaluate
        maybe_auto_evaluate(tenant_id, alert_id)
    except Exception:
        pass
    return {"alert_id": alert_id, "risk": risk, "grouped": False}


def _notify(tenant_id: str, alert_id: str, title: str, severity: str, score: float) -> None:
    """Queue an in-app notification; channels are attempted by the scheduler.

    No outbound network call happens inside the ingest path, so a down email
    server can never slow down detection.
    """
    db = get_db()
    db.execute(
        "INSERT INTO notification_channels (id, tenant_id, kind, name, config_json, status, created_at)"
        " VALUES (?,?,?,?,?,?,?)",
        (str(uuid.uuid4()), tenant_id, "in_app", "alert-queue", j({
            "alert_id": alert_id, "title": title, "severity": severity, "risk": score, "read": False,
        }), "pending", utcnow()),
    )


# ---------------------------------------------------------------- hunting
HUNT_ALIASES = {
    "host": "host.name", "hostname": "host.name", "user": "user.name", "username": "user.name",
    "process": "process.name", "cmd": "process.command_line", "command": "process.command_line",
    "parent_process": "process.parent.name", "parent": "process.parent.name", "path": "file.path", "file": "file.path",
    "src_ip": "source.ip", "ip": "source.ip", "destination": "destination.ip",
    "dst_ip": "destination.ip", "dns": "dns.question.name", "action": "event.action",
    "type": "event.type", "sha256": "file.hash.sha256",
    "family": "log_profile.family", "format": "log_profile.format", "observer": "observer.ip",
}


HUNT_FIELD_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$")


def hunt(tenant_id: str, query: str, limit: int = 100) -> list[dict[str, Any]]:
    """Small, safe query language over normalized events.

    Supports: field=value, field:value, field~substring, level>=high,
    free text, and `limit` is enforced by the caller. No SQL is accepted.
    """
    db = get_db()
    clauses = []
    params: list[Any] = [tenant_id]
    text = (query or "").strip()
    if len(text) > 4096:
        raise ValueError("hunt query exceeds 4096 characters")
    terms = _split_terms(text)
    if len(terms) > 64:
        raise ValueError("hunt query exceeds 64 terms")
    for token in terms:
        if token.startswith("-"):
            negate = True
            token = token[1:]
        else:
            negate = False
        if not token:
            continue
        op = None
        for candidate in ("~=", ">=", "<=", "~", "=", ":"):
            if candidate in token:
                op = candidate
                field, value = token.split(candidate, 1)
                break
        if op is None:
            sql = "normalized_json LIKE ?"
            params.append(f"%{token}%")
        else:
            field = field.strip()
            value = value.strip().strip('"').strip("'")
            field = HUNT_ALIASES.get(field.lower(), field)
            if field == "event.type":
                expr = "event_type"
            elif field.startswith("raw."):
                field = field[4:]
                if not HUNT_FIELD_RE.match(field):
                    raise ValueError(f"invalid field name: {field!r}")
                expr = f"json_extract(raw_json, '$.{field}')"
            elif field in ("asset", "asset.id", "identity.id"):
                expr = "identity_id" if field == "identity.id" else "asset_id"
            elif field in ("severity", "level"):
                levels = {"informational": 0, "low": 1, "medium": 4, "high": 7, "critical": 9}
                if value.lower() in levels:
                    value = str(levels[value.lower()])
                if not re.fullmatch(r"[0-9]{1,2}", value) or int(value) > 10:
                    raise ValueError("severity must be 0–10 or a severity name")
                comparator = op if op in (">=", "<=") else "="
                sql = f"severity {comparator} ?"
                params.append(int(value))
                clauses.append(("NOT " if negate else "") + sql)
                continue
            elif field in ("source", "category", "event_type"):
                expr = {"category": "category", "event_type": "event_type"}.get(field, "source")
            else:
                if not HUNT_FIELD_RE.match(field):
                    raise ValueError(f"invalid field name: {field!r}")
                expr = f"json_extract(normalized_json, '$.{field}')"
            if op == "~":
                sql = f"{expr} LIKE ?"
                params.append(f"%{value}%")
            elif op == "~=":
                sql = f"{expr} LIKE ?"
                params.append(f"%{value}%")
            elif op in (">=", "<="):
                try:
                    number = float(value)
                except ValueError:
                    raise ValueError(f"field {field!r} needs a numeric value for {op}")
                sql = f"CAST({expr} AS REAL) {op} ?"
                params.append(number)
            else:
                sql = f"LOWER(CAST({expr} AS TEXT)) = LOWER(?)"
                params.append(value)
        clauses.append(("NOT " if negate else "") + sql)
    where = " AND ".join(clauses) if clauses else "1=1"
    rows = db.query(
        f"SELECT * FROM events WHERE tenant_id=? AND {where} ORDER BY ts DESC LIMIT ?",
        params + [int(limit)],
    )
    return [_shape_event(row) for row in rows]


def _split_terms(query: str) -> list[str]:
    import shlex
    try:
        return shlex.split(query)
    except ValueError:
        return query.split()


def _shape_event(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": row["id"],
        "event_id": row["event_id"],
        "ts": row["ts"],
        "source": row["source"],
        "event_type": row["event_type"],
        "category": row["category"],
        "severity": row["severity"],
        "raw": unj(row["raw_json"], {}),
        "normalized": unj(row["normalized_json"], {}),
        "asset_id": row["asset_id"],
        "identity_id": row["identity_id"],
    }


def stats(tenant_id: str) -> dict[str, Any]:
    db = get_db()
    fleet = db.required("SELECT COUNT(*) AS total, COUNT(CASE WHEN health='online' THEN 1 END) AS live "
                   "FROM agent_health WHERE tenant_id=?", (tenant_id,))
    counts = {
        "events": db.required("SELECT COUNT(*) c FROM events WHERE tenant_id=?", (tenant_id,))["c"],
        "alerts": db.required("SELECT COUNT(*) c FROM alerts WHERE tenant_id=?", (tenant_id,))["c"],
        "open_alerts": db.required("SELECT COUNT(*) c FROM alerts WHERE tenant_id=? AND status IN ('new','triaged','investigating')", (tenant_id,))["c"],
        "incidents": db.required("SELECT COUNT(*) c FROM incidents WHERE tenant_id=?", (tenant_id,))["c"],
        "agents": fleet["total"], "agents_online": fleet["live"],
        "assets": db.required("SELECT COUNT(*) c FROM assets WHERE tenant_id=?", (tenant_id,))["c"],
        "identities": db.required("SELECT COUNT(*) c FROM identities WHERE tenant_id=?", (tenant_id,))["c"],
        "ai_calls": db.required("SELECT COUNT(*) c FROM ai_calls WHERE tenant_id=?", (tenant_id,))["c"],
        "flagged_ai_calls": db.required("SELECT COUNT(*) c FROM ai_calls WHERE tenant_id=? AND flagged=1", (tenant_id,))["c"],
        "runs": db.required("SELECT COUNT(*) c FROM runs WHERE tenant_id=?", (tenant_id,))["c"],
    }
    by_sev = db.query(
        "SELECT severity, COUNT(*) c FROM alerts WHERE tenant_id=? AND status IN ('new','triaged','investigating')"
        " GROUP BY severity", (tenant_id,))
    counts["by_severity"] = {row["severity"]: row["c"] for row in by_sev}
    counts["metrics"] = metrics.snapshot()
    return counts


def iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()
