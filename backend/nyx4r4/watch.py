"""Tenant-scoped source monitoring and evidence views."""
from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256

from fastapi import APIRouter, HTTPException, Request

from .auth import require
from .compliance import FRAMEWORKS
from .db import get_db, j, unj
from .security import audit, utcnow

router = APIRouter()


def read(tenant, key, fallback):
    row = get_db().one("SELECT value_json FROM settings WHERE tenant_id=? AND key=?", (tenant, key))
    return unj(row["value_json"], fallback) if row else fallback


def save(tenant, key, value):
    get_db().execute("INSERT OR REPLACE INTO settings(tenant_id,key,value_json,updated_at) VALUES(?,?,?,?)",
                     (tenant, key, j(value), utcnow()))


def criteria(request, clauses, params, rules=False):
    q = request.query_params
    for key, field in (("rule", "rule_key"), ("status", "status"), ("severity", "level" if rules else "severity")):
        if q.get(key):
            clauses.append(field + "=?")
            params.append(q[key])
    fields = {"src_ip": "json_extract(e.normalized_json,'$.source.ip')",
              "dst_ip": "json_extract(e.normalized_json,'$.destination.ip')",
              "host": "json_extract(e.normalized_json,'$.host.name')",
              "asset": "e.asset_id", "event_type": "e.event_type"}
    checks = []
    for key, expr in fields.items():
        if q.get(key):
            checks.append(expr + "=?")
            params.append(q[key])
    for key, op in (("since", ">="), ("until", "<=")):
        if q.get(key):
            try:
                datetime.fromisoformat(q[key].replace("Z", "+00:00"))
            except ValueError:
                raise HTTPException(422, f"{key} must be an ISO timestamp")
            checks.append("julianday(e.ts)" + op + "julianday(?)")
            params.append(q[key])
    if checks:
        source = ("alerts a JOIN alert_events ae ON ae.alert_id=a.id" if rules else "alert_events ae")
        link = ("a.tenant_id=rules.tenant_id AND a.rule_key=rules.rule_key AND e.tenant_id=a.tenant_id"
                if rules else "ae.alert_id=alerts.id AND e.tenant_id=alerts.tenant_id")
        clauses.append("EXISTS (SELECT 1 FROM " + source +
                       " JOIN events e ON e.id=CAST(ae.event_id AS INTEGER) WHERE " + link +
                       " AND " + " AND ".join(checks) + ")")


def paths(value):
    if not isinstance(value, list) or len(value) > 32 or any(
            not isinstance(x, str) or not x or len(x) > 400 or any(ord(c) < 32 for c in x) for x in value):
        raise HTTPException(422, "Choose up to 32 advertised paths")
    return sorted(set(value))


def heartbeat(tenant, agent, payload):
    key = "paths:" + agent
    if "available_paths" in payload:
        listed = paths(payload["available_paths"])
        if listed != read(tenant, key, []):
            save(tenant, key, listed)
    return read(tenant, "watch:" + agent, [])


@router.get("/monitoring")
def overview(request: Request):
    user = require("read")(request)
    tenant = user["tenant_id"]
    db = get_db()
    config = read(tenant, "monitoring", {})
    assets = db.query("SELECT s.id,s.hostname,s.site,s.asset_type,s.agent_id,s.criticality,h.health,h.last_seen,"
                      "(SELECT MAX(e.ingest_at) FROM events e WHERE e.tenant_id=s.tenant_id AND e.asset_id=s.id) AS seen "
                      "FROM assets s LEFT JOIN agent_health h ON h.tenant_id=s.tenant_id "
                      "AND h.id=COALESCE(s.agent_id,(SELECT id FROM agents WHERE tenant_id=s.tenant_id "
                      "AND hostname=s.hostname AND status!='revoked' ORDER BY created_at DESC LIMIT 1)) "
                      "WHERE s.tenant_id=? ORDER BY s.site,s.asset_type,s.hostname", (tenant,))
    org = db.one("SELECT name FROM tenants WHERE id=?", (tenant,))
    agents = []
    if user["role"] in ("security_admin", "super_admin"):
        for row in db.query("SELECT id,hostname FROM agents WHERE tenant_id=? AND status!='revoked'", (tenant,)):
            agents.append(dict(row, paths=read(tenant, "paths:"+row["id"], []),
                               selected=read(tenant, "watch:"+row["id"], [])))
    return {"tenant_id": tenant, "organization": (org or {}).get("name", ""), "assets": assets, "config": config, "agents": agents,
            "controls": {k: [{"code": c, "label": title, "signal": signal} for c, title, signal in controls]
                         for k, controls in FRAMEWORKS.items()}}


@router.patch("/monitoring")
def configure(request: Request, payload: dict):
    user = require("admin")(request)
    tenant = user["tenant_id"]
    if "agent" in payload:
        agent = str(payload["agent"])
        if not get_db().one("SELECT id FROM agents WHERE tenant_id=? AND id=? AND status!='revoked'", (tenant, agent)):
            raise HTTPException(404, "Unknown agent")
        chosen = paths(payload.get("paths"))
        if not set(chosen).issubset(read(tenant, "paths:"+agent, [])):
            raise HTTPException(422, "Host has not offered this path")
        save(tenant, "watch:"+agent, chosen)
        audit(tenant, user["email"], "dlp.select", target=agent, detail={"path_count": len(chosen)})
        return {"ok": True}
    config = read(tenant, "monitoring", {})
    for field in payload:
        if field not in {"frameworks", "critical_hosts", "services", "offline_minutes"}:
            raise HTTPException(422, "Unknown monitoring option")
        if field == "offline_minutes":
            if type(payload[field]) is not int or not 2 <= payload[field] <= 1440:
                raise HTTPException(422, "Choose 2 to 1440 minutes")
            config[field] = payload[field]
        else:
            values = paths(payload[field])
            if field == "frameworks" and not set(values).issubset(FRAMEWORKS):
                raise HTTPException(422, "Unknown framework")
            config[field] = values
    save(tenant, "monitoring", config)
    audit(tenant, user["email"], "monitoring.configure", detail={"keys": sorted(payload)})
    return config


def check_silence(tenant, now):
    from .pipeline import ingest_event
    config = read(tenant, "monitoring", {})
    for host in config.get("critical_hosts", []):
        row = get_db().one("SELECT MAX(last_seen) AS last FROM agents WHERE tenant_id=? AND hostname=? "
                           "AND status!='revoked'", (tenant, host))
        last = row["last"]
        if not last:
            continue
        stamp = datetime.fromisoformat(last.replace("Z", "+00:00")).astimezone(timezone.utc)
        key = "silence:" + host
        if (now - stamp).total_seconds() >= config.get("offline_minutes", 15)*60 and read(tenant, key, "") != last:
            ingest_event(tenant, "scheduler", {"event_type": "agent_silent",
                         "data": {"hostname": host, "last_seen": last}})
            save(tenant, key, last)


def signal(tenant, event):
    kind = event["event"]["type"]
    raw = event["raw"]
    host = str(raw.get("hostname") or event.get("host", {}).get("name") or "")[:120]
    entity = {"host": host}
    if kind == "agent_silent" and event["event"]["source"] == "scheduler":
        title = "Critical agent heartbeat overdue"
    elif kind in ("service_start", "service_stop"):
        service = str(raw.get("service_name") or "")
        if not service or service not in read(tenant, "monitoring", {}).get("services", []):
            return None
        title = "Watched service " + ("started" if kind == "service_start" else "stopped")
        entity["service"] = service
    elif kind == "dlp_observation" and raw.get("findings"):
        title = "Sensitive pattern in a monitored file"
        entity["path"] = str(raw.get("path", ""))[:400]
    else:
        return None
    key = "watch-" + kind
    return dict(rule_key=key, name=title, level="high", confidence=0.85, entity=entity, attack=[],
                description=title + ". Confirm the observation and check planned changes.",
                dedup_key=sha256(j([key, entity]).encode()).hexdigest())
