"""Operational evidence and handoff. Read and write in the current tenant."""

from datetime import datetime
from fastapi import APIRouter, HTTPException, Request
from .auth import require, capabilities_for
from .db import get_db, unj
from .security import audit, utcnow
from .safeguards import lock, read, write

router = APIRouter()


def elapsed(start, end):
    if start and end:
        try:
            value = (
                datetime.fromisoformat(end) - datetime.fromisoformat(start)
            ).total_seconds()
            if value >= 0:
                return round(value, 2)
        except (TypeError, ValueError, OverflowError):
            pass
    return None


def alert_clock(tenant, alert):
    row = get_db().required(
        """SELECT
        (SELECT ts FROM events e JOIN alert_events l ON e.id=CAST(l.event_id AS INTEGER)
        WHERE l.alert_id=? AND e.tenant_id=? ORDER BY e.id LIMIT 1) AS observed,
        (SELECT min(ts) FROM audit_events WHERE tenant_id=? AND target=?
        AND action='alert.update' AND json_extract(detail_json,'$.status') IN ('closed','resolved')) AS done""",
        (alert["id"], tenant, tenant, alert["id"]),
    )
    return {
        "detect_seconds": elapsed(row["observed"], alert["created_at"]),
        "resolve_seconds": elapsed(alert["created_at"], row["done"]),
    }


def close_snapshot(conn, t, cid):
    def rows(sql, *args):
        return [dict(r) for r in conn.execute(sql, args)]

    case = rows(
        "SELECT case_no,title,severity,created_at,closed_at,close_reason FROM incidents WHERE tenant_id=? AND id=?",
        t,
        cid,
    )[0]
    case["resolution_seconds"] = elapsed(case["created_at"], case["closed_at"])
    case["timeline"] = rows(
        "SELECT kind,message,created_at FROM timeline WHERE tenant_id=? AND incident_id=? ORDER BY rowid DESC LIMIT 200",
        t,
        cid,
    )[::-1]
    case["evidence"] = rows(
        "SELECT name,sha256,created_at FROM evidence WHERE tenant_id=? AND incident_id=? ORDER BY rowid DESC LIMIT 200",
        t,
        cid,
    )
    case["actions"] = rows(
        """SELECT playbook_key,status,started_at,ended_at,steps_json FROM runs
        WHERE tenant_id=? AND dry_run=0 AND (incident_id=? OR alert_id IN
        (SELECT alert_id FROM incident_alerts WHERE incident_id=?)) ORDER BY started_at DESC LIMIT 100""",
        t,
        cid,
        cid,
    )
    for run in case["actions"]:
        run["steps"] = [
            {k: s.get(k) for k in ("action", "status")}
            for s in unj(run.pop("steps_json"), [])
            if isinstance(s, dict)
        ]
    write(conn, t, "closure:" + cid, case)


@router.post("/handover")
def handover(payload: dict, request: Request):
    user = require("investigate")(request)
    note = payload.get("note")
    if not isinstance(note, str) or not 1 <= len(note.strip()) <= 1000:
        raise HTTPException(422, "Write 1 to 1000 characters")
    t = user["tenant_id"]
    with get_db().tx() as conn:
        lock(conn)
        notes = read(conn, t, "handover", [])
        notes.insert(0, {"author": user["email"], "ts": utcnow(), "note": note.strip()})
        write(conn, t, "handover", notes[:30])
        audit(t, user["email"], "shift.handover", transaction=conn)
    return {"ok": True}


@router.get("/handover")
def review(request: Request):
    user = require("read")(request)
    t = user["tenant_id"]
    with get_db().tx() as conn:
        return {
            "notes": read(conn, t, "handover", [])
            if "investigate" in capabilities_for(user["role"])
            else [],
            "validation": read(conn, t, "drill:validation"),
            "restore": read(conn, "", "drill:restore")
            if user["role"] == "super_admin"
            else None,
        }


@router.post("/subject/{identity_id}")
def subject(identity_id: str, payload: dict, request: Request):
    user = require("read")(request)
    if user["role"] != "super_admin":
        raise HTTPException(403, "Super administrator required")
    t = user["tenant_id"]
    with get_db().tx() as conn:
        lock(conn)
        row = conn.execute(
            "SELECT * FROM identities WHERE tenant_id=? AND id=?", (t, identity_id)
        ).fetchone()
        if not row:
            raise HTTPException(404, "Unknown identity")
        action = payload.get("operation")
        if action == "export":
            after = payload.get("after", 0)
            if type(after) is not int or not 0 <= after < 2**63:
                raise HTTPException(422, "Invalid cursor")
            events = [
                dict(r)
                for r in conn.execute(
                    "SELECT id,event_type,ts,source FROM events WHERE tenant_id=? AND identity_id=? AND id>? ORDER BY id LIMIT 500",
                    (t, identity_id, after),
                )
            ]
            result = {"identity": dict(row), "event_references": events}
        elif action == "erase_directory" and payload.get("confirm") == identity_id:
            if row["privilege"] != "standard" or row["status"] != "active":
                raise HTTPException(
                    409, "Review access controls before erasing a restricted identity"
                )
            conn.execute(
                "DELETE FROM identities WHERE tenant_id=? AND id=?", (t, identity_id)
            )
            conn.execute(
                "UPDATE events SET identity_id=NULL WHERE tenant_id=? AND identity_id=?",
                (t, identity_id),
            )
            result = {
                "erased": "directory only",
                "retained": "event content, cases, audit, archives and backups",
            }
        else:
            raise HTTPException(422, "Choose export or confirm directory erasure")
        audit(
            t, user["email"], "subject." + action, target=identity_id, transaction=conn
        )
        return result


@router.post("/retention-policy")
def policy(payload: dict, request: Request):
    user = require("admin")(request)
    allowed = {"events", "alerts", "captures", "cases", "audit"}
    if set(payload) != allowed or any(
        type(v) is not int or not 1 <= v <= 3650 for v in payload.values()
    ):
        raise HTTPException(422, "Supply five day counts between 1 and 3650")
    if payload["captures"] > payload["events"]:
        raise HTTPException(422, "Capture retention cannot exceed event retention")
    tenant = user["tenant_id"]
    with get_db().tx() as conn:
        lock(conn)
        row = conn.execute(
            "SELECT settings_json FROM tenants WHERE id=?", (tenant,)
        ).fetchone()
        data = unj(row[0], {})
        data["retention_days"] = payload["events"]
        from .db import j

        conn.execute("UPDATE tenants SET settings_json=? WHERE id=?", (j(data), tenant))
        write(conn, tenant, "lifecycle", payload)
        audit(
            tenant, user["email"], "retention.policy", detail=payload, transaction=conn
        )
    return payload


@router.get("/retention-policy")
def periods(request: Request):
    from .config import settings

    t = require("admin")(request)["tenant_id"]
    with get_db().tx() as conn:
        config = unj(
            conn.execute(
                "SELECT settings_json FROM tenants WHERE id=?", (t,)
            ).fetchone()[0],
            {},
        )
        days = config.get("retention_days", settings.retention_days)
        result = read(
            conn,
            t,
            "lifecycle",
            {
                "events": days,
                "alerts": days,
                "captures": days,
                "cases": 365,
                "audit": 365,
            },
        )
        result["events"] = days
        return result
