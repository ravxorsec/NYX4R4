"""Ingestion, events, hunting, alerts, cases, assets, identities, and agents."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import uuid
from typing import Any

from fastapi import APIRouter, Header, HTTPException, Request

from .auth import capabilities_for, require
from .config import settings
from .db import get_db, j, unj
from .pipeline import _shape_event, hunt, ingest_event, queue_release, queue_slot, stats
from .security import audit, ingest_limiter, iso_in, new_token, token_hash, utcnow
from .seed import load_content, seed_demo
from .soar import next_case_no

router = APIRouter(prefix="/api", tags=["operations"])
from . import fusion
from . import watch
router.include_router(watch.router)
from . import safeguards, continuity
router.include_router(continuity.router)
router.include_router(safeguards.router)
router.include_router(fusion.router)


def _opt_text(value: Any, limit: int = 200) -> str | None:
    """Optional text field from request JSON: non-strings become text, empty becomes None."""
    if value is None:
        return None
    text = str(value).strip()[:limit]
    return text or None


# ------------------------------------------------------------------ ingest
def _tenant_from_key(api_key: str | None) -> tuple[str, str]:
    if not api_key:
        raise HTTPException(status_code=401, detail="missing API key")
    if not ingest_limiter.check(f"key:{api_key[:12]}"):
        raise HTTPException(status_code=429, detail="ingest rate limit exceeded")
    db = get_db()
    row = db.one("SELECT * FROM api_keys WHERE key_hash=? AND revoked=0 AND tenant_id IN (SELECT id FROM tenants WHERE status='active')", (token_hash(api_key),))
    if row:
        scopes = {str(s) for s in (unj(row["scopes_json"], []) or [])}
        # Empty scopes are treated as legacy ingest keys. MCP-only keys must not ingest.
        if scopes and not ({"ingest", "*"} & scopes):
            raise HTTPException(status_code=403, detail="this API key has no ingest scope")
        db.execute("UPDATE api_keys SET last_used=? WHERE id=?", (utcnow(), row["id"]))
        return row["tenant_id"], row["name"]
    agent = db.one("SELECT * FROM agents WHERE token_hash=? AND status<>'revoked' AND tenant_id IN (SELECT id FROM tenants WHERE status='active')", (token_hash(api_key),))
    if agent:
        db.execute("UPDATE agents SET last_seen=? WHERE id=?", (utcnow(), agent["id"]))
        return agent["tenant_id"], f"agent:{agent['hostname']}"
    raise HTTPException(status_code=401, detail="invalid API key")


@router.post("/ingest")
def ingest(payload: dict, request: Request, x_api_key: str | None = Header(default=None),
           x_nyx4r4_signature: str | None = Header(default=None)) -> dict:
    tenant_id, label = _tenant_from_key(x_api_key)
    if label.startswith("agent:"):
        _enforce_static_binding(x_api_key or "", request)
    payload = payload if isinstance(payload, dict) else {}
    events = payload.get("events")
    if not isinstance(events, list) or not events:
        raise HTTPException(status_code=422, detail="events must be a non-empty list")
    if len(events) > 500:
        raise HTTPException(status_code=422, detail="at most 500 events per request")
    if any(not isinstance(event, dict) for event in events):
        raise HTTPException(422, "each event must be an object")
    signature = (x_nyx4r4_signature or "").strip().lower()
    if signature:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        expected = hmac.new((x_api_key or "").encode(), canonical, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, signature):
            raise HTTPException(status_code=401, detail="invalid batch signature")
    if not queue_slot(settings.ingest_queue_limit):
        raise HTTPException(status_code=429, detail="ingest queue full; retry with backoff")
    results = []
    try:
        from .operations import reserve
        if not reserve(tenant_id, len(events)):
            audit(tenant_id, label, "ingest.quota", outcome="denied", detail={"count": len(events)})
            raise HTTPException(429, "tenant API intake limit reached", headers={"Retry-After": "60"})
        for event in events:
            ev = dict(event)
            source = ev.get("source") or payload.get("source") or label
            results.append(ingest_event(tenant_id, str(source)[:120], ev, actor=f"ingest:{label}"))
    finally:
        queue_release()
    return {"accepted": len(results), "results": results}


@router.get("/events")
def list_events(request: Request, limit: int = 100, category: str | None = None,
                q: str | None = None) -> dict:
    user = require("read")(request)
    tenant_id = user["tenant_id"]
    db = get_db()
    clauses = ["tenant_id=?"]
    params: list[Any] = [tenant_id]
    if category:
        clauses.append("category=?")
        params.append(category)
    if q:
        clauses.append("normalized_json LIKE ?")
        params.append(f"%{q}%")
    params.append(max(1, min(limit, 500)))
    rows = db.query(
        f"SELECT * FROM events WHERE {' AND '.join(clauses)} ORDER BY id DESC LIMIT ?", params)
    events = [_shape_event(r) for r in rows]
    cats = db.query("SELECT category, COUNT(*) c FROM events WHERE tenant_id=? GROUP BY category", (tenant_id,))
    return {"events": events, "categories": {r["category"]: r["c"] for r in cats}}


@router.get("/events/{row_id}")
def get_event(row_id: int, request: Request) -> dict:
    user = require("read")(request)
    row = get_db().one("SELECT * FROM events WHERE tenant_id=? AND id=?", (user["tenant_id"], row_id))
    if not row:
        raise HTTPException(status_code=404, detail="event not found")
    event = _shape_event(row)
    alerts = get_db().query(
        "SELECT a.id, a.title, a.severity, a.risk_score FROM alerts a JOIN alert_events ae ON ae.alert_id=a.id"
        " WHERE a.tenant_id=? AND ae.event_id=?", (user["tenant_id"], str(row_id)))
    event["alerts"] = alerts
    return event


@router.post("/hunt")
def run_hunt(payload: dict, request: Request) -> dict:
    user = require("investigate")(request)
    query = str(payload.get("query", "")).strip()
    if not query:
        raise HTTPException(status_code=422, detail="query is empty")
    if len(query) > 2000:
        raise HTTPException(status_code=422, detail="query is too long (max 2000 characters)")
    try:
        limit = int(payload.get("limit", 100))
    except (TypeError, ValueError):
        raise HTTPException(status_code=422, detail="limit must be a number")
    try:
        results = hunt(user["tenant_id"], query, max(1, min(limit, 1000)))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    audit(user["tenant_id"], user["email"], "hunt.query", detail={"query": query[:300], "hits": len(results)})
    return {"query": query, "count": len(results), "results": results}


@router.get("/hunts")
def saved_hunts(request: Request) -> dict:
    user = require("read")(request)
    row = get_db().one("SELECT value_json FROM settings WHERE tenant_id=? AND key='saved_hunts'",
                       (user["tenant_id"],))
    return {"hunts": unj(row["value_json"], []) if row else []}


@router.post("/hunts")
def save_hunt(payload: dict, request: Request) -> dict:
    user = require("investigate")(request)
    name = str(payload.get("name", "")).strip()[:80]
    query = str(payload.get("query", "")).strip()
    if not name or not query:
        raise HTTPException(status_code=422, detail="name and query are required")
    db = get_db()
    row = db.one("SELECT value_json FROM settings WHERE tenant_id=? AND key='saved_hunts'", (user["tenant_id"],))
    stored = unj(row["value_json"], []) if row else []
    hunts = [h for h in stored if isinstance(h, dict) and h.get("name") != name] if isinstance(stored, list) else []
    hunts.append({"name": name, "query": query, "created_at": utcnow(), "created_by": user["email"]})
    db.execute("INSERT OR REPLACE INTO settings (tenant_id, key, value_json, updated_at) VALUES (?,?,?,?)",
               (user["tenant_id"], "saved_hunts", j(hunts), utcnow()))
    audit(user["tenant_id"], user["email"], "hunt.save", detail={"name": name})
    return {"ok": True, "hunts": hunts}


@router.delete("/hunts/{name}")
def delete_hunt(name: str, request: Request) -> dict:
    user = require("investigate")(request)
    db = get_db()
    row = db.one("SELECT value_json FROM settings WHERE tenant_id=? AND key='saved_hunts'", (user["tenant_id"],))
    stored = unj(row["value_json"], []) if row else []
    hunts = [h for h in stored if isinstance(h, dict) and h.get("name") != name] if isinstance(stored, list) else []
    db.execute("INSERT OR REPLACE INTO settings (tenant_id, key, value_json, updated_at) VALUES (?,?,?,?)",
               (user["tenant_id"], "saved_hunts", j(hunts), utcnow()))
    return {"ok": True}


# ------------------------------------------------------------------ alerts
@router.get("/alerts")
def list_alerts(request: Request, status: str | None = None, severity: str | None = None,
                rule_prefix: str | None = None, limit: int = 100, offset: int = 0,
                owner: str = "all") -> dict:
    user = require("read")(request)
    clauses = ["tenant_id=?"]
    params: list[Any] = [user["tenant_id"]]
    if status:
        clauses.append("status=?")
        params.append(status)
    if severity:
        clauses.append("severity=?")
        params.append(severity)
    watch.criteria(request, clauses, params)
    if rule_prefix:
        clauses.append("rule_key LIKE ?")
        params.append(rule_prefix.replace("%", "") + "%")
    if owner == "mine":
        clauses.append("assignee=?")
        params.append(user["email"])
    elif owner == "unassigned":
        clauses.append("COALESCE(assignee, '')=''")
    elif owner != "all":
        raise HTTPException(status_code=422, detail="invalid ownership filter")
    if not 0 <= offset <= 2**63 - 1:
        raise HTTPException(status_code=422, detail="invalid offset")
    size = max(1, min(limit, 500))
    params.extend((size + 1, offset))
    rows = get_db().query(
        f"SELECT * FROM alerts WHERE {' AND '.join(clauses)} ORDER BY risk_score DESC, last_seen DESC, id LIMIT ? OFFSET ?",
        params)
    more = len(rows) > size
    rows = rows[:size]
    for row in rows:
        row["risk_breakdown"] = unj(row["risk_breakdown_json"], {})
        row["entity"] = unj(row["entity_json"], {})
        row["attack"] = unj(row["attack_json"], [])
    return {"alerts": rows, "has_more": more, "can_claim": "investigate" in capabilities_for(user["role"])}


@router.post("/alerts/{alert_id}/claim")
def claim_alert(alert_id: str, request: Request) -> dict:
    """Only one investigator can take an unassigned open alert."""
    user = require("investigate")(request)
    return claim_for_investigator(alert_id, user)


def claim_for_investigator(alert_id: str, user: dict) -> dict:
    tenant = user["tenant_id"]
    with get_db().tx() as conn:
        changed = conn.execute(
            "UPDATE alerts SET assignee=?, updated_at=? WHERE tenant_id=? AND id=? "
            "AND COALESCE(assignee, '')='' AND status IN ('new','triaged','investigating')",
            (user["email"], utcnow(), tenant, alert_id))
        if not changed.rowcount:
            if not conn.execute("SELECT id FROM alerts WHERE tenant_id=? AND id=?", (tenant, alert_id)).fetchone():
                raise HTTPException(status_code=404, detail="alert not found")
            raise HTTPException(status_code=409, detail="Alert already assigned or closed. Refresh the queue.")
        audit(tenant, user["email"], "alert.claim", target=alert_id, transaction=conn)
    return {"assignee": user["email"]}


@router.get("/alerts/{alert_id}")
def get_alert(alert_id: str, request: Request) -> dict:
    user = require("read")(request)
    db = get_db()
    row = db.one("SELECT * FROM alerts WHERE tenant_id=? AND id=?", (user["tenant_id"], alert_id))
    if not row:
        raise HTTPException(status_code=404, detail="alert not found")
    row["can_investigate"] = "investigate" in capabilities_for(user["role"])
    row["can_respond"] = "respond" in capabilities_for(user["role"])
    row["risk_breakdown"] = unj(row["risk_breakdown_json"], {})
    row["entity"] = unj(row["entity_json"], {})
    row["attack"] = unj(row["attack_json"], [])
    events = db.query(
        "SELECT e.* FROM events e JOIN alert_events ae ON ae.event_id=CAST(e.id AS TEXT)"
        " WHERE ae.alert_id=? AND e.tenant_id=? ORDER BY e.id DESC LIMIT 20", (alert_id, user["tenant_id"]))
    row["events"] = [_shape_event(e) for e in events]
    row["incidents"] = db.query(
        "SELECT i.id, i.case_no, i.title FROM incidents i JOIN incident_alerts ia ON ia.incident_id=i.id"
        " WHERE ia.alert_id=? AND i.tenant_id=?", (alert_id, user["tenant_id"]))
    row["rule"] = db.one("SELECT rule_key, name, status, yaml FROM rules WHERE tenant_id=? AND rule_key=?",
                         (user["tenant_id"], row["rule_key"]))
    # Resolve only a published tenant rule's explicitly linked procedure.
    row["suggested_playbook"] = None
    if row["rule"] and row["rule"]["status"] == "published":
        hint = re.search(r"^response: Use (pb-[a-z0-9-]{1,120})\.", row["rule"]["yaml"], re.M)
        if hint and db.one("SELECT 1 FROM playbooks WHERE tenant_id=? AND playbook_key=? AND status='active'",
                           (user["tenant_id"], hint[1])):
            row["suggested_playbook"] = hint[1]
    row["clock"]=continuity.alert_clock(user["tenant_id"],row)
    return row


@router.patch("/alerts/{alert_id}")
def update_alert(alert_id: str, payload: dict, request: Request) -> dict:
    user = require("investigate")(request)
    tenant = user["tenant_id"]
    status = payload.get("status")
    owner = payload.get("assignee")
    note = payload.get("note")
    if note is not None and (not isinstance(note, str) or len(note) > 1000):
        raise HTTPException(status_code=422, detail="note must be text up to 1000 characters")
    note = (note or "").strip()
    if status not in (None, "new", "triaged", "investigating", "resolved", "false_positive", "closed"):
        raise HTTPException(status_code=422, detail="invalid status")
    if status in ("resolved", "closed", "false_positive") and not note:
        raise HTTPException(status_code=422, detail="a closure note is required")
    if owner is not None and (not isinstance(owner, str) or len(owner) > 254):
        raise HTTPException(status_code=422, detail="invalid assignee")
    if not status and owner is None and not note:
        raise HTTPException(status_code=422, detail="no changes requested")
    with get_db().tx() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT assignee, status,rule_key FROM alerts WHERE tenant_id=? AND id=?",
                           (tenant, alert_id)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="alert not found")
        detail = {"status": status}
        if owner is not None:
            owner = owner.strip()
            if "expected_owner" in payload and payload["expected_owner"] != row["assignee"]:
                raise HTTPException(status_code=409, detail="Ownership changed. Refresh the queue.")
            if "admin" not in capabilities_for(user["role"]) and (owner or row["assignee"] != user["email"]):
                raise HTTPException(status_code=403, detail="Only administrators can reassign another investigator.")
            if row["status"] not in ("new", "triaged", "investigating"):
                raise HTTPException(status_code=409, detail="Reopen this alert before changing ownership.")
            if owner:
                target = conn.execute("SELECT role FROM users WHERE tenant_id=? AND email=? AND status='active'",
                                      (tenant, owner)).fetchone()
                if not target or "investigate" not in capabilities_for(target["role"]):
                    raise HTTPException(status_code=422, detail="Select an active investigator in this tenant.")
            detail.update(previous_assignee=row["assignee"], assignee=owner)
        if status or owner is not None:
            conn.execute("UPDATE alerts SET status=COALESCE(?,status), assignee=COALESCE(?,assignee), "
                         "updated_at=? WHERE tenant_id=? AND id=?", (status, owner, utcnow(), tenant, alert_id))
        if note:
            detail["note"] = note
        audit(tenant, user["email"], "alert.note" if note else "alert.update", target=alert_id,
              detail=detail, transaction=conn)
    if row["rule_key"]=="signal-novel" and status in ("false_positive","resolved"):
        from .signals import drift
        stats=drift(tenant)
        if stats["warning"]:
            from .pipeline import ingest_event
            ingest_event(tenant,"baseline-monitor",{"event_type":"model_drift","data":stats},actor=user["email"])
    return {"ok": True}


# ------------------------------------------------------------------ incidents
@router.get("/incidents")
def list_incidents(request: Request, status: str | None = None) -> dict:
    user = require("read")(request)
    db = get_db()
    sql = "SELECT * FROM incidents WHERE tenant_id=?"
    params: list[Any] = [user["tenant_id"]]
    if status:
        sql += " AND status=?"
        params.append(status)
    sql += " ORDER BY created_at DESC LIMIT 200"
    incidents = db.query(sql, params)
    for inc in incidents:
        inc["alerts"] = db.query(
            "SELECT a.id, a.title, a.severity, a.risk_score FROM alerts a"
            " JOIN incident_alerts ia ON ia.alert_id=a.id WHERE ia.incident_id=? AND a.tenant_id=?", (inc["id"], user["tenant_id"]))
        inc["tasks"] = db.query("SELECT * FROM tasks WHERE incident_id=? AND tenant_id=? ORDER BY created_at",
                                (inc["id"], user["tenant_id"]))
    return {"incidents": incidents}


@router.post("/incidents")
def create_incident(payload: dict, request: Request) -> dict:
    user = require("investigate")(request)
    title = str(payload.get("title", "")).strip()
    if len(title) < 3:
        raise HTTPException(status_code=422, detail="title is too short")
    severity = payload.get("severity", "medium")
    if severity not in ("informational", "low", "medium", "high", "critical"):
        raise HTTPException(status_code=422, detail="invalid severity")
    alert_ids = payload.get("alert_ids") or []
    if not isinstance(alert_ids, list):
        raise HTTPException(status_code=422, detail="alert_ids must be a list")
    assignee = _opt_text(payload.get("assignee"), 120)
    db = get_db()
    inc_id = str(uuid.uuid4())
    for attempt in range(5):
        case_no = next_case_no(db, user["tenant_id"])
        try:
            db.execute(
                "INSERT INTO incidents (id, tenant_id, case_no, title, severity, status, assignee, sla_due,"
                " created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (inc_id, user["tenant_id"], case_no, title[:200], severity, "open", assignee,
                 iso_in(86400 if severity in ("critical", "high") else 172800), utcnow(), utcnow()),
            )
            break
        except Exception as exc:
            if "UNIQUE" not in str(exc).upper() or attempt == 4:
                raise
    for alert_id in alert_ids[:50]:
        if not isinstance(alert_id, str):
            continue
        exists = db.one("SELECT id FROM alerts WHERE tenant_id=? AND id=?", (user["tenant_id"], alert_id))
        if exists:
            db.execute("INSERT OR IGNORE INTO incident_alerts (incident_id, alert_id) VALUES (?,?)", (inc_id, alert_id))
            db.execute("UPDATE alerts SET status='investigating', updated_at=? WHERE id=?", (utcnow(), alert_id))
    db.execute(
        "INSERT INTO timeline (id, tenant_id, incident_id, kind, message, actor, created_at)"
        " VALUES (?,?,?,?,?,?,?)",
        (str(uuid.uuid4()), user["tenant_id"], inc_id, "created", f"Case {case_no} opened", user["email"], utcnow()))
    audit(user["tenant_id"], user["email"], "incident.create", target=inc_id, detail={"case": case_no})
    return {"id": inc_id, "case_no": case_no}


@router.get("/incidents/{incident_id}")
def get_incident(incident_id: str, request: Request) -> dict:
    user = require("read")(request)
    db = get_db()
    inc = db.one("SELECT * FROM incidents WHERE tenant_id=? AND id=?", (user["tenant_id"], incident_id))
    if not inc:
        raise HTTPException(status_code=404, detail="incident not found")
    tid = user["tenant_id"]
    inc["alerts"] = db.query(
        "SELECT a.* FROM alerts a JOIN incident_alerts ia ON ia.alert_id=a.id"
        " WHERE ia.incident_id=? AND a.tenant_id=?", (incident_id, tid))
    for alert in inc["alerts"]:
        alert["risk_breakdown"] = unj(alert["risk_breakdown_json"], {})
    # The timeline references tenant-scoped events instead of duplicating untrusted payloads.
    inc["observations"] = db.query(
        "SELECT DISTINCT e.id, e.ts, e.source, e.event_type, e.ingest_at FROM incident_alerts ia "
        "JOIN alerts a ON a.id=ia.alert_id JOIN alert_events ae ON ae.alert_id=a.id "
        "JOIN events e ON e.id=CAST(ae.event_id AS INTEGER) AND e.tenant_id=a.tenant_id "
        "WHERE ia.incident_id=? AND a.tenant_id=? ORDER BY e.id DESC LIMIT 50", (incident_id, tid))
    inc["tasks"] = db.query("SELECT * FROM tasks WHERE incident_id=? AND tenant_id=? ORDER BY created_at",
                            (incident_id, tid))
    inc["evidence"] = db.query("SELECT * FROM evidence WHERE incident_id=? AND tenant_id=? ORDER BY created_at DESC",
                               (incident_id, tid))
    inc["comments"] = db.query("SELECT * FROM comments WHERE incident_id=? AND tenant_id=? ORDER BY created_at",
                               (incident_id, tid))
    inc["timeline"] = db.query("SELECT * FROM timeline WHERE incident_id=? AND tenant_id=? ORDER BY created_at",
                               (incident_id, tid))
    inc["runs"] = db.query("SELECT * FROM runs WHERE incident_id=? AND tenant_id=? ORDER BY started_at DESC",
                           (incident_id, tid))
    inc["resolution_seconds"]=continuity.elapsed(inc["created_at"],inc["closed_at"])
    with db.tx() as conn:
        inc["closure_report"]=safeguards.read(conn,tid,"closure:"+incident_id)
    return inc


@router.patch("/incidents/{incident_id}")
def update_incident(incident_id: str, payload: dict, request: Request) -> dict:
    user = require("investigate")(request)
    db = get_db()
    inc = db.one("SELECT * FROM incidents WHERE tenant_id=? AND id=?", (user["tenant_id"], incident_id))
    if not inc:
        raise HTTPException(status_code=404, detail="incident not found")
    allowed = {"status", "assignee", "severity", "summary", "close_reason", "lessons"}
    updates: dict[str, Any] = {}
    for key in allowed:
        if key not in payload:
            continue
        value = payload[key]
        if key in ("summary", "close_reason", "lessons"):
            updates[key] = None if value is None else str(value)[:4000]
        else:
            updates[key] = _opt_text(value, 120)
    if "status" in updates and updates["status"] not in (
            "open", "investigating", "contained", "closed", "resolved"):
        raise HTTPException(status_code=422, detail="invalid case status")
    if "severity" in updates and updates["severity"] not in (
            "informational", "low", "medium", "high", "critical"):
        raise HTTPException(status_code=422, detail="invalid severity")
    if "status" in updates and updates["status"] in ("closed", "resolved"):
        if not payload.get("close_reason"):
            raise HTTPException(status_code=422, detail="close_reason is required to close a case")
        updates["closed_at"] = utcnow()
    elif "status" in updates:
        updates["closed_at"] = None
    if updates:
        sets = ", ".join(f"{k}=?" for k in updates)
        with db.tx() as conn:
            conn.execute(f"UPDATE incidents SET {sets}, updated_at=? WHERE id=?",
                       list(updates.values()) + [utcnow(), incident_id])
            conn.execute(
                "INSERT INTO timeline (id, tenant_id, incident_id, kind, message, actor, created_at)"
                " VALUES (?,?,?,?,?,?,?)",
                (str(uuid.uuid4()), user["tenant_id"], incident_id, "update",
                 "Updated: " + ", ".join(sorted(updates)), user["email"], utcnow()))
            audit(user["tenant_id"], user["email"], "incident.update", target=incident_id, detail=updates, transaction=conn)
            if updates.get("closed_at"):
                continuity.close_snapshot(conn,user["tenant_id"],incident_id)
    return {"ok": True}


@router.post("/incidents/{incident_id}/tasks")
def add_task(incident_id: str, payload: dict, request: Request) -> dict:
    user = require("investigate")(request)
    db = get_db()
    if not db.one("SELECT id FROM incidents WHERE tenant_id=? AND id=?", (user["tenant_id"], incident_id)):
        raise HTTPException(status_code=404, detail="incident not found")
    task_id = str(uuid.uuid4())
    db.execute(
        "INSERT INTO tasks (id, tenant_id, incident_id, title, status, assignee, due_at, created_at, updated_at)"
        " VALUES (?,?,?,?,?,?,?,?,?)",
        (task_id, user["tenant_id"], incident_id, str(payload.get("title", "task"))[:200], "open",
         _opt_text(payload.get("assignee"), 120), _opt_text(payload.get("due_at"), 40), utcnow(), utcnow()))
    audit(user["tenant_id"], user["email"], "task.create", target=task_id)
    return {"id": task_id}


@router.patch("/tasks/{task_id}")
def update_task(task_id: str, payload: dict, request: Request) -> dict:
    user = require("investigate")(request)
    db = get_db()
    task = db.one("SELECT * FROM tasks WHERE tenant_id=? AND id=?", (user["tenant_id"], task_id))
    if not task:
        raise HTTPException(status_code=404, detail="task not found")
    status = payload.get("status", task["status"])
    if status not in ("open", "in_progress", "done", "blocked"):
        raise HTTPException(status_code=422, detail="invalid task status")
    db.execute("UPDATE tasks SET status=?, assignee=COALESCE(?, assignee), updated_at=? WHERE id=?",
               (status, _opt_text(payload.get("assignee"), 120), utcnow(), task_id))
    return {"ok": True}


@router.post("/incidents/{incident_id}/comments")
def add_comment(incident_id: str, payload: dict, request: Request) -> dict:
    user = require("investigate")(request)
    body = str(payload.get("body", "")).strip()
    if not body:
        raise HTTPException(status_code=422, detail="comment is empty")
    db = get_db()
    if not db.one("SELECT id FROM incidents WHERE tenant_id=? AND id=?", (user["tenant_id"], incident_id)):
        raise HTTPException(status_code=404, detail="incident not found")
    db.execute("INSERT INTO comments (id, tenant_id, incident_id, author, body, created_at) VALUES (?,?,?,?,?,?)",
               (str(uuid.uuid4()), user["tenant_id"], incident_id, user["email"], body[:4000], utcnow()))
    db.execute("INSERT INTO timeline (id, tenant_id, incident_id, kind, message, actor, created_at)"
               " VALUES (?,?,?,?,?,?,?)",
               (str(uuid.uuid4()), user["tenant_id"], incident_id, "comment", body[:200], user["email"], utcnow()))
    return {"ok": True}


@router.post("/incidents/{incident_id}/evidence")
def add_evidence(incident_id: str, payload: dict, request: Request) -> dict:
    user = require("investigate")(request)
    name = str(payload.get("name", "")).strip()
    if not name:
        raise HTTPException(status_code=422, detail="evidence name required")
    content = payload.get("content")
    data = content.encode() if isinstance(content, str) else b""
    sha = hashlib.sha256(data).hexdigest() if data else str(payload.get("sha256") or "").strip()[:128]
    if not sha:
        raise HTTPException(status_code=422, detail="provide content or sha256")
    db = get_db()
    if not db.one("SELECT id FROM incidents WHERE tenant_id=? AND id=?", (user["tenant_id"], incident_id)):
        raise HTTPException(status_code=404, detail="incident not found")
    ev_id = str(uuid.uuid4())
    chain = [{"at": utcnow(), "actor": user["email"], "action": "collected", "sha256": sha}]
    db.execute(
        "INSERT INTO evidence (id, tenant_id, incident_id, kind, name, sha256, size, ref, chain_json,"
        " created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (ev_id, user["tenant_id"], incident_id, str(payload.get("kind", "artifact"))[:40], name[:200], sha,
         len(data), _opt_text(payload.get("ref"), 500), j(chain), user["email"], utcnow()))
    audit(user["tenant_id"], user["email"], "evidence.add", target=ev_id, detail={"sha256": sha})
    return {"id": ev_id, "sha256": sha}


# ------------------------------------------------------------------ assets and identities
@router.get("/assets")
def list_assets(request: Request, q: str | None = None) -> dict:
    user = require("read")(request)
    db = get_db()
    sql = "SELECT * FROM assets WHERE tenant_id=?"
    params: list[Any] = [user["tenant_id"]]
    if q:
        sql += " AND (hostname LIKE ? OR ip LIKE ?)"
        params += [f"%{q}%", f"%{q}%"]
    assets = db.query(sql + " ORDER BY hostname LIMIT 500", params)
    for asset in assets:
        asset["tags"] = unj(asset["tags_json"], [])
        asset["agent"] = db.one("SELECT id, status, version, last_seen, health FROM agent_health"
                                " WHERE tenant_id=? AND hostname=? ORDER BY status='revoked', created_at DESC LIMIT 1",
                                (user["tenant_id"], asset["hostname"]))
        asset["open_alerts"] = db.required(
            "SELECT COUNT(*) c FROM alerts WHERE tenant_id=? AND status IN ('new','triaged','investigating')"
            " AND json_extract(entity_json,'$.host')=?", (user["tenant_id"], asset["hostname"]))["c"]
    return {"assets": assets}


@router.patch("/assets/{asset_id}")
def update_asset(asset_id: str, payload: dict, request: Request) -> dict:
    user = require("investigate")(request)
    db = get_db()
    asset = db.one("SELECT * FROM assets WHERE tenant_id=? AND id=?", (user["tenant_id"], asset_id))
    if not asset:
        raise HTTPException(status_code=404, detail="asset not found")
    if "tags" in payload:
        from .operations import passive
        previous = unj(asset["tags_json"], [])
        proposed = payload["tags"]
        if not isinstance(proposed, list) or len(proposed) > 20 or any(not isinstance(t, str) or len(t) > 40 for t in proposed):
            raise HTTPException(422, "invalid tags")
        if "isolated" in proposed and "isolated" not in previous:
            raise HTTPException(403, "isolation requires an approved playbook")
        if passive(previous) and not passive(proposed) and "admin" not in capabilities_for(user["role"]):
            raise HTTPException(403, "only administrators can remove monitor-only protection")
    if payload.get("criticality") in ("informational", "low", "medium", "high", "critical", "unknown"):
        db.execute("UPDATE assets SET criticality=?, updated_at=? WHERE id=?",
                   (payload["criticality"], utcnow(), asset_id))
    if isinstance(payload.get("tags"), list):
        db.execute("UPDATE assets SET tags_json=?, updated_at=? WHERE id=?",
                   (j([str(t)[:40] for t in payload["tags"][:20]]), utcnow(), asset_id))
    if "asset_type" in payload:
        from .defense import normalize_asset_type
        try:
            asset_type = normalize_asset_type(payload.get("asset_type"))
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc))
        db.execute("UPDATE assets SET asset_type=?, updated_at=? WHERE id=?", (asset_type, utcnow(), asset_id))
    audit(user["tenant_id"], user["email"], "asset.update", target=asset_id,
          detail={k: payload[k] for k in ("criticality", "tags", "asset_type") if k in payload})
    return {"ok": True}


@router.get("/identities")
def list_identities(request: Request) -> dict:
    user = require("read")(request)
    db = get_db()
    people = db.query("SELECT * FROM identities WHERE tenant_id=? ORDER BY username LIMIT 500", (user["tenant_id"],))
    for person in people:
        person["open_alerts"] = db.required(
            "SELECT COUNT(*) c FROM alerts WHERE tenant_id=? AND status IN ('new','triaged','investigating')"
            " AND json_extract(entity_json,'$.user')=?", (user["tenant_id"], person["username"]))["c"]
    return {"identities": people}


@router.patch("/identities/{identity_id}")
def update_identity(identity_id: str, payload: dict, request: Request) -> dict:
    user = require("investigate")(request)
    with get_db().tx() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if not conn.execute("SELECT id FROM identities WHERE tenant_id=? AND id=?", (user["tenant_id"], identity_id)).fetchone():
            raise HTTPException(status_code=404, detail="identity not found")
        if "status" in payload and payload["status"] not in ("active", "disabled", "dormant"):
            raise HTTPException(422, "invalid status")
        if "privilege" in payload and payload["privilege"] not in ("standard", "service", "privileged", "admin", "unknown"):
            raise HTTPException(422, "invalid privilege")
        if "status" in payload:
            conn.execute("UPDATE identities SET status=?, updated_at=? WHERE id=?",
                       (payload["status"], utcnow(), identity_id))
        if payload.get("privilege") in ("standard", "service", "privileged", "admin", "unknown"):
            conn.execute("UPDATE identities SET privilege=?, updated_at=? WHERE id=?",
                       (payload["privilege"], utcnow(), identity_id))
        audit(user["tenant_id"], user["email"], "identity.update", target=identity_id, detail={k: payload[k] for k in ("status", "privilege") if k in payload}, transaction=conn)
        return {"ok": True}


@router.get("/graph")
def entity_graph(request: Request, entity: str) -> dict:
    user = require("read")(request)
    db = get_db()
    kind, _, value = entity.partition(":")
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    if kind not in ("host", "user", "ip"):
        raise HTTPException(status_code=422, detail="entity must be host:, user:, or ip:")
    nodes.append({"id": entity, "kind": kind, "label": value})
    if kind == "host":
        asset = db.one("SELECT * FROM assets WHERE tenant_id=? AND hostname=?", (user["tenant_id"], value))
        if asset:
            for tag in unj(asset["tags_json"], []):
                nodes.append({"id": f"tag:{tag}", "kind": "tag", "label": tag})
                edges.append({"source": entity, "target": f"tag:{tag}", "label": "tagged"})
        alerts = db.query(
            "SELECT id, title, severity FROM alerts WHERE tenant_id=? AND json_extract(entity_json,'$.host')=?"
            " ORDER BY last_seen DESC LIMIT 10", (user["tenant_id"], value))
        for alert in alerts:
            nodes.append({"id": f"alert:{alert['id']}", "kind": "alert", "label": alert["title"][:40],
                          "severity": alert["severity"]})
            edges.append({"source": entity, "target": f"alert:{alert['id']}", "label": "raised"})
        users = db.query(
            "SELECT DISTINCT json_extract(normalized_json,'$.user.name') AS u FROM events"
            " WHERE tenant_id=? AND json_extract(normalized_json,'$.host.name')=? AND u IS NOT NULL LIMIT 10",
            (user["tenant_id"], value))
        for row in users:
            if row["u"]:
                nodes.append({"id": f"user:{row['u']}", "kind": "user", "label": row["u"]})
                edges.append({"source": f"user:{row['u']}", "target": entity, "label": "acted on"})
    elif kind == "user":
        ident = db.one("SELECT * FROM identities WHERE tenant_id=? AND username=?", (user["tenant_id"], value))
        if ident:
            nodes.append({"id": f"priv:{ident['privilege']}", "kind": "privilege", "label": ident["privilege"]})
            edges.append({"source": entity, "target": f"priv:{ident['privilege']}", "label": "holds"})
        alerts = db.query(
            "SELECT id, title, severity FROM alerts WHERE tenant_id=? AND json_extract(entity_json,'$.user')=?"
            " LIMIT 10", (user["tenant_id"], value))
        for alert in alerts:
            nodes.append({"id": f"alert:{alert['id']}", "kind": "alert", "label": alert["title"][:40],
                          "severity": alert["severity"]})
            edges.append({"source": entity, "target": f"alert:{alert['id']}", "label": "raised"})
    else:
        asset = db.one("SELECT hostname FROM assets WHERE tenant_id=? AND ip=?", (user["tenant_id"], value))
        if asset:
            nodes.append({"id": f"host:{asset['hostname']}", "kind": "host", "label": asset["hostname"]})
            edges.append({"source": entity, "target": f"host:{asset['hostname']}", "label": "belongs to"})
    if kind in ("host","ip"):
        for fp in db.query("SELECT DISTINCT kind,value FROM fingerprint_history WHERE tenant_id=? AND ((?='host' AND host=?) OR (?='ip' AND ip=?)) LIMIT 50",(user["tenant_id"],kind,value,kind,value)):
            label=fp["kind"]+":"+fp["value"]
            nodes.append({"id":label,"kind":fp["kind"],"label":fp["value"]})
            edges.append({"source":entity,"target":label,"label":"observed"})
    return {"entity": entity, "nodes": nodes, "edges": edges}


# ------------------------------------------------------------------ agents
@router.get("/agents")
def list_agents(request: Request) -> dict:
    user = require("read")(request)
    db = get_db()
    agents = db.query("SELECT id, hostname, site, version, status, last_seen, policy_json, created_at,"
                      " health, offline_minutes FROM agent_health WHERE tenant_id=? ORDER BY hostname",
                      (user["tenant_id"],))
    for agent in agents:
        agent["policy"] = unj(agent["policy_json"], {})
    return {"agents": agents}


@router.post("/agents/enroll-token")
def create_enroll_token(payload: dict, request: Request) -> dict:
    user = require("manage_agents")(request)
    try:
        ttl = max(60, min(int(payload.get("ttl_seconds", 3600)), 86400))
    except (TypeError, ValueError):
        raise HTTPException(status_code=422, detail="ttl_seconds must be a number")
    token = new_token(24)
    expires = iso_in(ttl)
    mode = payload.get("mode", "dynamic")
    if mode not in ("static", "dynamic"):
        raise HTTPException(status_code=422, detail="mode must be static or dynamic")
    host_bind = _opt_text(payload.get("hostname"), 120)
    db = get_db()
    db.execute(
        "INSERT INTO enrollment_tokens (id, tenant_id, token_hash, site, expires_at, created_by, created_at,"
        " mode, hostname) VALUES (?,?,?,?,?,?,?,?,?)",
        (str(uuid.uuid4()), user["tenant_id"], token_hash(token), _opt_text(payload.get("site"), 80),
         expires, user["email"], utcnow(), mode, host_bind))
    audit(user["tenant_id"], user["email"], "agent.enroll_token",
          detail={"mode": mode, "host_bound": bool(host_bind)})
    return {"token": token, "expires_at": expires, "mode": mode,
            "hostname": host_bind,
            "note": "The token is single-use. Give it to the agent installer."}


@router.post("/agents/enroll")
def enroll_agent(payload: dict, request: Request) -> dict:
    token = payload.get("token")
    if not isinstance(token, str) or not token.strip() or len(token) > 256:
        raise HTTPException(422, "token must be a non-empty enrollment token")
    token = token.strip()
    hostname = payload.get("hostname")
    if not isinstance(hostname, str) or not hostname.strip():
        raise HTTPException(422, "hostname must be a non-empty string")
    hostname = hostname.strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,119}", hostname):
        raise HTTPException(status_code=422, detail="hostname contains unsupported characters")
    db = get_db()
    row = db.one("SELECT * FROM enrollment_tokens WHERE token_hash=? AND used_at IS NULL AND tenant_id IN (SELECT id FROM tenants WHERE status='active')",
                 (token_hash(token),))
    if not row:
        raise HTTPException(status_code=401, detail="invalid or used enrollment token")
    if row["expires_at"] < utcnow():
        raise HTTPException(status_code=401, detail="enrollment token expired")
    host = hostname[:120]
    if row.get("hostname") and row["hostname"] != host:
        raise HTTPException(status_code=401, detail="enrollment token is bound to another host")
    mode = row.get("mode") or "dynamic"
    if mode not in ("static", "dynamic"):
        mode = "dynamic"
    payload_ip = _opt_text(payload.get("ip"), 64)
    client_ip = request.client.host if request.client else ""
    try:
        import ipaddress
        ipaddress.ip_address(client_ip)
    except ValueError:
        client_ip = ""
    # Prefer the observed source address. A static host stays pinned to it; payload IP is a fallback.
    bind_ip = client_ip or payload_ip or "unknown"
    if mode == "static" and row.get("bound_ip") and row["bound_ip"] != bind_ip:
        raise HTTPException(status_code=401, detail="static enrollment token is bound to another address")
    # Mark the token used atomically so two concurrent enrollments cannot both win.
    if mode == "static":
        consumed = db.execute("UPDATE enrollment_tokens SET used_at=?, bound_ip=? WHERE id=? AND used_at IS NULL",
                              (utcnow(), bind_ip, row["id"]))
    else:
        consumed = db.execute("UPDATE enrollment_tokens SET used_at=? WHERE id=? AND used_at IS NULL",
                              (utcnow(), row["id"]))
    if (consumed.rowcount or 0) != 1:
        raise HTTPException(status_code=401, detail="invalid or used enrollment token")
    options = unj(row.get("options_json"), {})
    tags = options.get("tags", [])
    collection = options.get("collection", "standard")
    agent_token = new_token(32)
    agent_id = str(uuid.uuid4())
    site = _opt_text(payload.get("site"), 80) or row["site"]
    version = _opt_text(payload.get("version"), 20) or "0.1.0"
    ip = payload_ip
    os_name = _opt_text(payload.get("os"), 80)
    db.execute(
        "INSERT INTO agents (id, tenant_id, hostname, site, version, status, token_hash, last_seen,"
        " policy_json, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (agent_id, row["tenant_id"], host, site, version, "online", token_hash(agent_token), utcnow(),
         j({"profile": collection, "collect": ["process", "auth", "file", "network"] if collection == "standard" else [],
            "tamper_heartbeat": True, "allow_quarantine": False, "client_mode": mode,
            "bound_ip": bind_ip if mode == "static" else None}), utcnow(), utcnow()),
    )
    # One asset row per host and tenant: re-enrolling a host updates its record.
    existing_asset = db.one("SELECT id, tags_json FROM assets WHERE tenant_id=? AND hostname=?", (row["tenant_id"], host))
    if existing_asset:
        if tags:
            merged = sorted(set(unj(existing_asset["tags_json"], [])) | set(tags))
            db.execute("UPDATE assets SET tags_json=? WHERE id=? AND tenant_id=?",
                       (j(merged), existing_asset["id"], row["tenant_id"]))
        db.execute("UPDATE assets SET ip=COALESCE(?, ip), os=COALESCE(?, os), site=COALESCE(?, site), updated_at=?"
                   " WHERE id=?", (ip, os_name, site, utcnow(), existing_asset["id"]))
    else:
        db.execute(
            "INSERT INTO assets (id, tenant_id, hostname, ip, os, site, criticality, tags_json,"
            " created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (str(uuid.uuid4()), row["tenant_id"], host, ip, os_name, site, "medium", j(tags), utcnow(), utcnow()),
        )
    db.execute("UPDATE assets SET agent_id=? WHERE tenant_id=? AND hostname=?", (agent_id, row["tenant_id"], host))
    audit(row["tenant_id"], f"agent:{hostname}", "agent.enroll", target=agent_id,
          detail={"site": site, "client_mode": mode})
    from .onboarding import triage_host
    try:
        posture = triage_host(row["tenant_id"], host, agent_id, actor=f"agent:{host}")
    except Exception as exc:  # onboarding must never fail an enrolment
        posture = {"posture": "unknown", "error": str(exc)[:200]}
    return {"agent_id": agent_id, "token": agent_token, "client_mode": mode, "collection": collection,
            "onboarding": {"posture": posture.get("posture"), "severity": posture.get("severity"),
                           "critical": posture.get("critical"), "open_issues": posture.get("open_issues"),
                           "report_id": posture.get("report_id")},
            "note": "Store this token on the agent host only. It is shown once."}


def _enforce_static_binding(agent_token: str, request: Request) -> None:
    """Static-mode agents are bound to one IP. Dynamic agents may change address."""
    db = get_db()
    agent = db.one("SELECT * FROM agents WHERE token_hash=? AND status<>'revoked' AND tenant_id IN (SELECT id FROM tenants WHERE status='active')", (token_hash(agent_token),))
    if not agent:
        return
    policy = unj(agent["policy_json"], {})
    if not isinstance(policy, dict) or policy.get("client_mode") != "static":
        return
    bound = str(policy.get("bound_ip") or "")
    host = request.client.host if request.client else ""
    try:
        import ipaddress
        ipaddress.ip_address(host)
    except ValueError:
        return
    if bound and bound != host:
        audit(agent["tenant_id"], f"agent:{agent['hostname']}", "agent.static_binding_violation",
              target=agent["id"], outcome="denied", detail={"bound_ip": bound, "seen_ip": host})
        raise HTTPException(status_code=403, detail="static agent binding failed: source IP changed")


@router.post("/agents/heartbeat")
def heartbeat(payload: dict, request: Request, x_api_key: str | None = Header(default=None)) -> dict:
    """Agents identify with their token; the token binds the heartbeat to one agent."""
    if not x_api_key:
        raise HTTPException(status_code=401, detail="agent token required")
    _enforce_static_binding(x_api_key, request)
    db = get_db()
    agent = db.one("SELECT * FROM agents WHERE token_hash=? AND status<>'revoked' AND tenant_id IN (SELECT id FROM tenants WHERE status='active')", (token_hash(x_api_key),))
    if not agent:
        raise HTTPException(status_code=401, detail="unknown agent")
    if payload.get("agent_id") and payload["agent_id"] != agent["id"]:
        raise HTTPException(status_code=403, detail="token does not match agent")
    db.execute("UPDATE agents SET last_seen=?, version=COALESCE(?, version), updated_at=? WHERE id=?",
               (utcnow(), _opt_text(payload.get("version"), 20), utcnow(), agent["id"]))
    policy = unj(agent["policy_json"], {})
    if not isinstance(policy, dict):
        policy = {}
    # Isolation is stored as an asset tag set by the SOAR isolate_host action.
    asset = db.one("SELECT tags_json FROM assets WHERE tenant_id=? AND hostname=?",
                   (agent["tenant_id"], agent["hostname"]))
    tags = unj(asset["tags_json"], []) if asset else []
    from .operations import passive, protected_target
    policy["watch_paths"] = watch.heartbeat(agent["tenant_id"], agent["id"], payload)
    policy = {**policy, "state": ["isolated"] if isinstance(tags, list) and "isolated" in tags and not passive(tags) and not protected_target(agent["tenant_id"], agent["hostname"]) else []}
    return {"ok": True, "agent_id": agent["id"], "server_time": utcnow(), "policy": policy}


@router.post("/agents/{agent_id}/revoke")
def revoke_agent(agent_id: str, request: Request) -> dict:
    user = require("manage_agents")(request)
    db = get_db()
    agent = db.one("SELECT * FROM agents WHERE tenant_id=? AND id=?", (user["tenant_id"], agent_id))
    if not agent:
        raise HTTPException(status_code=404, detail="agent not found")
    db.execute("UPDATE agents SET status='revoked', token_hash=NULL, updated_at=? WHERE id=?", (utcnow(), agent_id))
    audit(user["tenant_id"], user["email"], "agent.revoke", target=agent_id, outcome="warning")
    return {"ok": True}


@router.get("/overview")
def overview(request: Request) -> dict:
    user = require("read")(request)
    db = get_db()
    tenant_id = user["tenant_id"]
    mode = db.one("SELECT mode, changed_at, changed_by FROM mode_state WHERE tenant_id=?",
                  (tenant_id,)) or {"mode": "blue"}
    recent = db.query(
        "SELECT id, title, severity, risk_score, status, last_seen, rule_key FROM alerts"
        " WHERE tenant_id=? ORDER BY last_seen DESC LIMIT 8", (tenant_id,))
    series_rows = db.query(
        "SELECT substr(ts,1,13) bucket, COUNT(*) c FROM events WHERE tenant_id=?"
        " GROUP BY bucket ORDER BY bucket DESC LIMIT 24", (tenant_id,))
    timeline = db.query(
        "SELECT ts, actor, action, target FROM audit_events WHERE tenant_id=? ORDER BY id DESC LIMIT 12",
        (tenant_id,))
    return {
        "stats": stats(tenant_id),
        "mode": mode,
        "recent_alerts": recent,
        "event_series": list(reversed(series_rows)),
        "activity": timeline,
        "coverage": _coverage_brief(tenant_id),
        "onboarding_hint": "Open Setup to finish onboarding." if not _setup_done(tenant_id) else "",
    }


def _setup_done(tenant_id: str) -> bool:
    tenant = get_db().one("SELECT settings_json FROM tenants WHERE id=?", (tenant_id,))
    return bool(unj(tenant["settings_json"], {}).get("setup_complete")) if tenant else False


def _coverage_brief(tenant_id: str) -> dict:
    from .purple import coverage
    cov = coverage(tenant_id)
    return cov["summary"]


@router.post("/demo/seed")
def seed_demo_endpoint(request: Request) -> dict:
    user = require("admin")(request)
    if settings.deployment != "training" or not settings.demo_mode:
        raise HTTPException(status_code=403, detail="demo seeding requires Training and NYX4R4_DEMO_MODE=1")
    return seed_demo(user["tenant_id"])


@router.post("/content/reload")
def reload_content(request: Request) -> dict:
    user = require("admin")(request)
    count = load_content(user["tenant_id"], overwrite=True)
    return {"imported": count}
