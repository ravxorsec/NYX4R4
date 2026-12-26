"""Tenant-local shift metrics and reviewed operational controls."""
import re
from fastapi import APIRouter, HTTPException, Request
from . import archive
from .auth import require, capabilities_for
from .config import settings
from .db import get_db
from .security import audit, utcnow

router = APIRouter()


@router.get("/fusion")
def fusion(request: Request, severity: str = "", unassigned: bool = False):
    user = require("read")(request)
    tenant = user["tenant_id"]
    db = get_db()
    params = (tenant, severity, severity, int(unassigned))
    clock_sql = """
        WITH recent AS (
          SELECT * FROM alerts WHERE tenant_id=? AND (?='' OR severity=?)
          AND (?=0 OR COALESCE(assignee,'')='') ORDER BY created_at DESC LIMIT 500
        ), clocks AS (
          SELECT a.id, a.status, a.created_at,
           (SELECT e.ts FROM alert_events l JOIN events e ON e.id=CAST(l.event_id AS INTEGER)
            WHERE l.alert_id=a.id AND e.tenant_id=a.tenant_id ORDER BY e.id LIMIT 1) AS observed,
           min(CASE WHEN h.action='alert.claim' OR json_extract(h.detail_json,'$.status')
               IN ('triaged','investigating','closed','resolved','false_positive') THEN h.ts END) AS ack,
           min(CASE WHEN h.action='alert.claim' OR length(json_extract(h.detail_json,'$.assignee'))>0 THEN h.ts END) AS assigned,
           min(CASE WHEN json_extract(h.detail_json,'$.status') IN ('resolved','closed') THEN h.ts END) AS done
          FROM recent a LEFT JOIN audit_events h ON h.tenant_id=a.tenant_id AND h.target=a.id
            AND h.action IN ('alert.claim','alert.update','alert.note')
          GROUP BY a.id
        )
        """
    aggregate = """SELECT count(*) AS sample, count(CASE WHEN status='false_positive' THEN 1 END) AS dismissed,
          round(avg(CASE WHEN julianday(observed)<=julianday(created_at)
            THEN (julianday(created_at)-julianday(observed))*86400 END),1) AS mttd,
          round(avg((julianday(ack)-julianday(created_at))*86400),1) AS mtta,
          round(avg((julianday(assigned)-julianday(created_at))*86400),1) AS assign_seconds,
          round(avg((julianday(done)-julianday(created_at))*86400),1) AS mttr
        FROM clocks"""
    metrics = db.one(clock_sql+aggregate,params)
    trend = db.query(clock_sql+aggregate.replace("SELECT count(*)", "SELECT substr(created_at,1,10) AS day, count(*)",1)
                     + " GROUP BY day ORDER BY day DESC LIMIT 30", params)
    queue = db.query("""SELECT id,title,severity,assignee,created_at FROM alerts WHERE tenant_id=?
        AND (?='' OR severity=?) AND (?=0 OR COALESCE(assignee,'')='')
        AND status IN ('new','investigating','triaged') AND julianday('now')-julianday(created_at)
          >= (CASE severity WHEN 'critical' THEN 15 WHEN 'high' THEN 60 ELSE 240 END)/1440.0
        ORDER BY risk_score DESC,created_at LIMIT 25""", params)
    profiles = db.query("""SELECT coalesce(json_extract(normalized_json,'$.log_profile.family'),'other') AS family,
        coalesce(json_extract(normalized_json,'$.log_profile.format'),event_type) AS format,count(*) AS total
        FROM (SELECT normalized_json,event_type FROM events WHERE tenant_id=? ORDER BY id DESC LIMIT 1000)
        GROUP BY family,format ORDER BY total DESC LIMIT 30""", (tenant,))
    result = {"advice": "investigate" in capabilities_for(user["role"]), "metrics": metrics, "trend":trend, "queue": queue, "profiles": profiles}
    if "admin" in capabilities_for(user["role"]):
        result["members"] = [r for r in db.query("""SELECT u.id,u.email,u.role,t.team FROM users u
            LEFT JOIN fusion_teams t ON t.user_id=u.id AND t.tenant_id=u.tenant_id
            WHERE u.tenant_id=? AND u.status='active' ORDER BY u.email""", (tenant,))
            if "investigate" in capabilities_for(r["role"])]
    if user["role"] == "super_admin":
        result["storage"] = {"hot": archive.capacity(settings.data_dir),
            "volumes": {k: archive.capacity(v) for k,v in archive.volumes().items()},
            "policy": db.one("SELECT volume,days FROM archive_policy WHERE tenant_id=?", (tenant,))}
    return result


@router.post("/fusion/team")
def team(request: Request, payload: dict):
    user = require("admin")(request)
    tenant = user["tenant_id"]
    name, member = payload.get("team"), payload.get("member")
    if not isinstance(name,str) or not re.fullmatch(r"[\w .-]{1,48}", name) or not name.strip() or not isinstance(member,str):
        raise HTTPException(422, "Invalid team or member")
    with get_db().tx() as conn:
        row = conn.execute("SELECT role FROM users WHERE tenant_id=? AND id=? AND status='active'", (tenant,member)).fetchone()
        if not row or "investigate" not in capabilities_for(row["role"]):
            raise HTTPException(404, "Investigator unavailable")
        conn.execute("INSERT OR REPLACE INTO fusion_teams(tenant_id,user_id,team) VALUES(?,?,?)", (tenant,member,name.strip()))
        audit(tenant,user["email"],"fusion.team",target=member,detail={"team":name.strip()},transaction=conn)
    return {"ok":True}


@router.post("/fusion/storage")
def storage(request: Request, payload: dict):
    user = require("admin")(request)
    if user["role"] != "super_admin":
        raise HTTPException(403, "Super administrator required")
    days, volume = payload.get("days"), payload.get("volume")
    if (type(days) is not int or not 1 <= days <= 3650 or not isinstance(volume,str)
            or volume not in archive.volumes() or payload.get("confirm") is not True):
        raise HTTPException(422, "Confirm an available volume and 1–3650 days")
    with get_db().tx() as conn:
        conn.execute("INSERT OR REPLACE INTO archive_policy(tenant_id,volume,days) VALUES(?,?,?)",
                     (user["tenant_id"],volume,days))
        audit(user["tenant_id"],user["email"],"archive.policy",detail={"days":days,"volume":volume},transaction=conn)
    return {"ok": True}


@router.post("/fusion/intel")
def intel(request: Request, payload: dict):
    user = require("investigate")(request)
    value = payload.get("value")
    if not isinstance(value,str) or not 1 <= len(value.strip()) <= 512:
        raise HTTPException(422, "Provide one indicator")
    rows = get_db().query("""SELECT ioc_type,source,confidence,expires_at FROM indicators
        WHERE tenant_id=? AND value=? AND (expires_at IS NULL OR expires_at>?) LIMIT 50""",
        (user["tenant_id"],value.strip(),utcnow()))
    audit(user["tenant_id"],user["email"],"fusion.lookup",detail={"matches":len(rows)})
    return {"matches":rows}


from .security import RateLimiter
from . import ai_runtime
from .guardrail import analyze
import os
import threading

_advice = RateLimiter(limit=3, window_seconds=60)
_slot = threading.Lock()


@router.post("/fusion/advice")
def advice(request: Request):
    user = require("investigate")(request)
    tenant = user["tenant_id"]
    fallback = {"advice": "Check sender time, framing and encoding. Compare one redacted sample with the sender schema. Validate a field mapping in staging before deployment.", "model": False}
    if (settings.ai_disabled or os.getenv("NYX4R4_LOG_ADVICE") != "1" or
            not re.fullmatch(r"https?://(?:127\.0\.0\.1|\[::1\])(?::[0-9]{1,5})?", ai_runtime.endpoint())):
        return fallback
    row = get_db().one("""SELECT substr(json_extract(raw_json,'$.message'),1,1024) AS sample FROM
        (SELECT raw_json,normalized_json FROM events WHERE tenant_id=? ORDER BY id DESC LIMIT 100)
        WHERE json_extract(normalized_json,'$.log_profile.format')='text' LIMIT 1""", (tenant,))
    if not row or not _advice.check(tenant) or not _slot.acquire(False):
        return fallback
    try:
        sample = row["sample"]
        if analyze(sample)["verdict"] != "allow":
            return fallback
        shape = re.sub(r"[^,|;:\s=\[\]{}]+", "FIELD", sample)
        audit(tenant,user["email"],"fusion.advice")
        result = ai_runtime.chat([{"role":"system","content":ai_runtime.SYSTEM_PROMPT},
            {"role":"user","content":"Suggest read-only parser troubleshooting for this masked delimiter pattern. Do not infer field meanings or give commands. "+shape}],
            timeout=8,max_tokens=180)
        text = result["text"]
        if isinstance(text,str) and text.strip() and analyze(text)["verdict"] == "allow":
            return {"model":True, "advice":text[:1500]}
    except ai_runtime.RuntimeUnavailable:
        pass
    finally:
        _slot.release()
    return fallback
