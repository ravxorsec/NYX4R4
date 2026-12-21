"""Operations endpoints: maintenance, backups, sessions, exports, intel import, red auth revoke."""
from __future__ import annotations

import csv
import io
import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Header, HTTPException, Request
from fastapi.responses import FileResponse, Response

from .reports import _csv_safe
from . import ai_automation, ai_runtime, autoimport, backups
from .auth import capabilities_for, require, resolve_session
from .config import settings
from .db import get_db, j, unj
from .maintenance import run_maintenance
from .parsers import describe_tools, parse_misp_attributes
from .routes_ops import _tenant_from_key
from .security import audit, utcnow

router = APIRouter(prefix="/api", tags=["operations"])

BACKUP_NAME = re.compile(r"^nyx4r4-backup-\d{8}T\d{6}Z\.zip$")
IOC_TYPES = {"ip", "domain", "url", "sha256", "md5", "email", "filename"}


def _csv_row(writer: Any, values: list[Any]) -> None:
    writer.writerow([_csv_safe(v) for v in values])


# ------------------------------------------------------------------ maintenance
@router.post("/maintenance/run")
def maintenance_run(request: Request) -> dict:
    user = require("manage_tenants")(request)
    summary = run_maintenance()
    audit(user["tenant_id"], user["email"], "maintenance.run", detail=summary)
    return {"ok": True, "summary": summary}


# ------------------------------------------------------------------ backups
@router.post("/backups")
def create_backup(request: Request) -> dict:
    user = require("manage_tenants")(request)
    try:
        result = backups.create_backup(user["email"])
    except FileExistsError:
        raise HTTPException(status_code=409, detail="backup with this timestamp already exists; retry in a second")
    audit(user["tenant_id"], user["email"], "backup.create", target=result["name"],
          detail={"sha256": result["sha256"]})
    return result


@router.get("/backups")
def list_backups_route(request: Request) -> dict:
    require("manage_tenants")(request)
    return {"backups": backups.list_backups(), "directory": str(settings.backup_dir)}


@router.get("/backups/{name}")
def download_backup(name: str, request: Request) -> FileResponse:
    user = require("manage_tenants")(request)
    if not BACKUP_NAME.fullmatch(name):
        raise HTTPException(status_code=400, detail="invalid backup name")
    backup_dir = settings.backup_dir.resolve()
    path = (backup_dir / name).resolve()
    if path.parent != backup_dir or not path.is_file():
        raise HTTPException(status_code=404, detail="backup not found")
    if not path.exists():
        raise HTTPException(status_code=404, detail="backup not found")
    audit(user["tenant_id"], user["email"], "backup.download", target=name)
    return FileResponse(path, media_type="application/zip", filename=name)


# ------------------------------------------------------------------ sessions
@router.get("/sessions")
def list_sessions(request: Request) -> dict:
    user = require()(request)
    rows = get_db().query(
        "SELECT id, ip, user_agent, created_at, expires_at, last_seen FROM sessions"
        " WHERE user_id=? AND revoked=0 AND expires_at > ? ORDER BY last_seen DESC",
        (user["id"], utcnow()))
    for row in rows:
        row["current"] = row["id"] == user["session_id"]
    return {"sessions": rows}


@router.delete("/sessions/{session_id}")
def revoke_session(session_id: str, request: Request) -> dict:
    user = require()(request)
    db = get_db()
    row = db.one("SELECT * FROM sessions WHERE id=?", (session_id,))
    if not row:
        raise HTTPException(status_code=404, detail="session not found")
    if row["user_id"] != user["id"]:
        if row["tenant_id"] != user["tenant_id"] and user["role"] != "super_admin":
            raise HTTPException(status_code=404, detail="session not found")
        have = require("admin")
        have(request)
    db.execute("UPDATE sessions SET revoked=1 WHERE id=?", (session_id,))
    audit(user["tenant_id"], user["email"], "session.revoke", target=session_id)
    return {"ok": True, "current": session_id == user["session_id"]}


# ------------------------------------------------------------------ CSV export
@router.get("/export/{kind}.csv")
def export_csv(kind: str, request: Request) -> Response:
    user = require("audit" if kind == "audit" else "read")(request)
    tenant_id = user["tenant_id"]
    db = get_db()
    buf = io.StringIO()
    writer = csv.writer(buf)
    if kind == "alerts":
        rows = db.query(
            "SELECT rule_key, title, severity, confidence, risk_score, status, count, assignee, first_seen,"
            " last_seen, entity_json FROM alerts WHERE tenant_id=? ORDER BY last_seen DESC LIMIT 5000", (tenant_id,))
        _csv_row(writer, ["rule_key", "title", "severity", "confidence", "risk_score", "status", "count",
                         "assignee", "first_seen", "last_seen", "entity"])
        for r in rows:
            _csv_row(writer, [r["rule_key"], r["title"], r["severity"], r["confidence"], r["risk_score"],
                             r["status"], r["count"], r["assignee"] or "", r["first_seen"], r["last_seen"],
                             json.dumps(unj(r["entity_json"], {}), sort_keys=True)])
    elif kind == "events":
        rows = db.query(
            "SELECT id, ts, source, event_type, category, severity, raw_json FROM events"
            " WHERE tenant_id=? ORDER BY id DESC LIMIT 5000", (tenant_id,))
        _csv_row(writer, ["id", "ts", "source", "event_type", "category", "severity", "raw"])
        for r in rows:
            _csv_row(writer, [r["id"], r["ts"], r["source"], r["event_type"], r["category"], r["severity"],
                             json.dumps(unj(r["raw_json"], {}), sort_keys=True)])
    elif kind == "cases":
        rows = db.query(
            "SELECT case_no, title, severity, status, assignee, created_at, closed_at, close_reason"
            " FROM incidents WHERE tenant_id=? ORDER BY created_at DESC LIMIT 1000", (tenant_id,))
        _csv_row(writer, ["case_no", "title", "severity", "status", "assignee", "created_at", "closed_at",
                         "close_reason"])
        for r in rows:
            _csv_row(writer, [r[k] if r[k] is not None else "" for k in
                             ("case_no", "title", "severity", "status", "assignee", "created_at", "closed_at",
                              "close_reason")])
    elif kind == "audit":
        rows = db.query(
            "SELECT id, ts, actor, action, target, outcome, hash FROM audit_events WHERE tenant_id=?"
            " ORDER BY id DESC LIMIT 5000", (tenant_id,))
        _csv_row(writer, ["id", "ts", "actor", "action", "target", "outcome", "hash"])
        for r in rows:
            _csv_row(writer, [r[k] if r[k] is not None else "" for k in
                             ("id", "ts", "actor", "action", "target", "outcome", "hash")])
    else:
        raise HTTPException(status_code=404, detail="unknown export; use alerts, events, cases, or audit")
    audit(tenant_id, user["email"], "export.csv", target=kind, detail={"rows": buf.getvalue().count("\n") - 1})
    filename = f"nyx4r4-{kind}-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.csv"
    return Response(content=buf.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


# ------------------------------------------------------------------ threat intel import
@router.post("/indicators/import")
def import_indicators(payload: dict, request: Request) -> dict:
    user = require("investigate")(request)
    fmt = str(payload.get("format", "json")).lower()
    content = str(payload.get("content", ""))
    if not content.strip():
        raise HTTPException(status_code=422, detail="content is empty")
    source = str(payload.get("source", "import"))[:80] or "import"
    items: list[dict[str, Any]] = []
    errors: list[str] = []
    if fmt == "json":
        try:
            data = json.loads(content)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=f"invalid JSON: {exc}")
        if not isinstance(data, list):
            raise HTTPException(status_code=422, detail="JSON must be an array of indicator objects")
        items = [row for row in data if isinstance(row, dict)]
    elif fmt == "csv":
        reader = csv.DictReader(io.StringIO(content))
        if not reader.fieldnames or "value" not in [f.strip() for f in reader.fieldnames if f]:
            raise HTTPException(status_code=422, detail="CSV needs a header row with at least: ioc_type,value")
        for row in reader:
            clean: dict[str, str] = {}
            for k, v in row.items():
                if not k:
                    continue  # ignore extra columns the header did not name
                if isinstance(v, list):
                    v = ",".join(str(x) for x in v)
                clean[k.strip()] = str(v or "").strip()
            items.append(clean)
    elif fmt == "misp":
        items = parse_misp_attributes(content)
        if not items:
            raise HTTPException(status_code=422, detail="no MISP attributes could be mapped (need type and value)")
        if "source" not in payload:
            source = "misp"
    else:
        raise HTTPException(status_code=422, detail="format must be json, csv, or misp")
    if len(items) > 5000:
        raise HTTPException(status_code=422, detail="at most 5000 indicators per import")
    db = get_db()
    imported = skipped = 0
    for index, row in enumerate(items):
        value = str(row.get("value", "")).strip()
        ioc_type = str(row.get("ioc_type") or row.get("type") or "").strip().lower()
        if not value or ioc_type not in IOC_TYPES or len(value) > 512:
            skipped += 1
            if len(errors) < 5:
                errors.append(f"row {index + 1}: invalid type or value")
            continue
        try:
            confidence = float(row.get("confidence", 0.6) or 0.6)
        except (TypeError, ValueError):
            confidence = 0.6
        confidence = max(0.0, min(1.0, confidence))
        if db.one("SELECT id FROM indicators WHERE tenant_id=? AND ioc_type=? AND value=?",
                  (user["tenant_id"], ioc_type, value)):
            skipped += 1
            continue
        tags = row.get("tags", [])
        if isinstance(tags, str):
            tags = [t.strip() for t in tags.split(";") if t.strip()]
        elif not isinstance(tags, list):
            tags = []
        tags = [str(t)[:80] for t in tags[:20]]
        expires_at = row.get("expires_at")
        if expires_at not in (None, ""):
            try:
                parsed = datetime.fromisoformat(str(expires_at).strip().replace("Z", "+00:00"))
            except ValueError:
                skipped += 1
                if len(errors) < 5:
                    errors.append(f"row {index + 1}: invalid expires_at (use ISO 8601)")
                continue
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            expires_at = parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        else:
            expires_at = None
        db.execute(
            "INSERT INTO indicators (id, tenant_id, ioc_type, value, confidence, source, tags_json, expires_at,"
            " created_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (str(uuid.uuid4()), user["tenant_id"], ioc_type, value, confidence, source[:80], json.dumps(tags),
             expires_at, utcnow()))
        imported += 1
    audit(user["tenant_id"], user["email"], "intel.import", detail={"format": fmt, "imported": imported,
                                                                   "skipped": skipped})
    return {"ok": True, "imported": imported, "skipped": skipped, "errors": errors}


# ------------------------------------------------------------------ tool artifacts
@router.get("/artifacts/tools")
def artifact_tools(request: Request) -> dict:
    require("read")(request)
    return {"tools": [autoimport.describe_detection()] + describe_tools(),
            "auto_detect": True,
            "note": "NYXARA parses tool output. It does not run nmap, tcpdump, Ghidra, or Metasploit. "
                    "tool='auto' (or empty) detects the format from the content. "
                    f"Files copied into the drop folder {settings.import_dir} are imported by the scheduler."}


@router.post("/artifacts/import")
def import_artifact(payload: dict, request: Request, x_api_key: str | None = Header(default=None)) -> dict:
    """Parse captured tool output into events. Session users need investigate; API keys work too.

    `tool` may be a parser key or "auto" (also the default) to detect the format.
    """
    user = getattr(request.state, "user", None) or resolve_session(request)
    if user:
        if "investigate" not in capabilities_for(user["role"]):
            raise HTTPException(status_code=403, detail="investigate capability required")
        if user.get("must_change_password"):
            raise HTTPException(status_code=403, detail="password change required before continuing")
        tenant_id, actor = user["tenant_id"], user["email"]
    else:
        tenant_id, actor = _tenant_from_key(x_api_key)
    tool = str(payload.get("tool") or "auto").strip() or "auto"
    content = payload.get("content")
    if not isinstance(content, str):
        raise HTTPException(status_code=422, detail="content must be a string")
    if len(content) > 2_000_000:
        raise HTTPException(status_code=422, detail="content exceeds the 2 MB import limit")
    target = str(payload.get("target") or "")[:200] or None
    try:
        result = autoimport.import_artifact_content(tenant_id, tool, content, target, actor=f"artifact:{actor}")
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    audit(tenant_id, actor, "artifact.import", target=result["tool"],
          detail={"events": result["ingested"], "alerts": len(result["alert_ids"]), "target": target,
                  "detected": result["detected_tool"], "confidence": result["confidence"],
                  "requested": tool})
    return result


# ------------------------------------------------------------------ AI runtime
@router.get("/ai/runtime")
def ai_status(request: Request) -> dict:
    user = require("read")(request)
    from .behavior import evaluate
    info = dict(ai_runtime.status())
    info["synthetic"] = evaluate()
    info["disabled"] = settings.ai_disabled
    info["assistant"] = get_db().required(
        "SELECT MAX(ts) last_call, COUNT(CASE WHEN outcome='withheld' THEN 1 END) withheld "
        "FROM audit_events WHERE tenant_id=? AND action='ai.assist'", (user["tenant_id"],))
    tenant_model = _tenant_model(user["tenant_id"])
    if tenant_model:
        info["configured_model"] = tenant_model
    return info


@router.post("/ai/runtime/model")
def ai_set_model(payload: dict, request: Request) -> dict:
    user = require("admin")(request)
    model = str(payload.get("model", "")).strip()
    if model and not ai_runtime.MODEL_NAME_RE.match(model):
        raise HTTPException(status_code=422, detail="invalid model name")
    db = get_db()
    tenant = db.required("SELECT settings_json FROM tenants WHERE id=?", (user["tenant_id"],))
    tenant_settings = unj(tenant["settings_json"], {})
    tenant_settings["llm_model"] = model
    db.execute("UPDATE tenants SET settings_json=? WHERE id=?", (j(tenant_settings), user["tenant_id"]))
    audit(user["tenant_id"], user["email"], "ai.model.set", target=model or "none")
    from .behavior import evaluate
    info = dict(ai_runtime.status())
    info["synthetic"] = evaluate()
    info["disabled"] = settings.ai_disabled
    info["assistant"] = get_db().required(
        "SELECT MAX(ts) last_call, COUNT(CASE WHEN outcome='withheld' THEN 1 END) withheld "
        "FROM audit_events WHERE tenant_id=? AND action='ai.assist'", (user["tenant_id"],))
    info["configured_model"] = model or None
    if model and info["reachable"]:
        names = [m["name"] for m in info["models"]]
        if names and model not in names and f"{model}:latest" not in names:
            info["warning"] = f"model '{model}' is not installed on the endpoint yet"
    return {"ok": True, "model": model or None, "runtime": info}


@router.post("/ai/runtime/pull")
def ai_pull_model(payload: dict, request: Request) -> dict:
    user = require("admin")(request)
    model = str(payload.get("model", "")).strip()
    try:
        result = ai_runtime.pull_model(model)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except ai_runtime.RuntimeUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    audit(user["tenant_id"], user["email"], "ai.model.pull", target=model)
    return result


@router.get("/ai/automation")
def ai_automation_status(request: Request) -> dict:
    user = require("read")(request)
    return ai_automation.overview(user["tenant_id"])


@router.patch("/ai/automation")
def ai_automation_update(payload: dict, request: Request) -> dict:
    user = require("admin")(request)
    try:
        ai_automation.save_config(user["tenant_id"], payload, user["email"])
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return {"ok": True, **ai_automation.overview(user["tenant_id"])}


@router.post("/ai/automation/run")
def ai_automation_run(payload: dict, request: Request) -> dict:
    user = require("respond")(request)
    try:
        return ai_automation.run_now(user["tenant_id"], user["email"], payload)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@router.get("/ai/automation/decisions")
def ai_automation_decisions(request: Request, limit: int = 50) -> dict:
    user = require("read")(request)
    return {"decisions": ai_automation.list_decisions(user["tenant_id"], limit)}


@router.post("/ai/assist")
def ai_assist(payload: dict, request: Request) -> dict:
    user = require("investigate")(request)
    task = str(payload.get("task", "ask"))
    if task not in ai_runtime.TASKS:
        raise HTTPException(status_code=422, detail=f"unknown task; allowed: {', '.join(ai_runtime.TASKS)}")
    tenant_id = user["tenant_id"]
    db = get_db()
    context: dict[str, Any] = {}
    if task == "explain_alert":
        alert_id = str(payload.get("alert_id", ""))
        row = db.one("SELECT * FROM alerts WHERE tenant_id=? AND id=?", (tenant_id, alert_id))
        if not row:
            raise HTTPException(status_code=404, detail="alert not found")
        alert = {k: row[k] for k in ("id", "title", "rule_key", "severity", "confidence", "risk_score",
                                     "status", "count", "first_seen", "last_seen", "explanation")}
        alert["entity"] = unj(row["entity_json"], {})
        alert["risk_breakdown"] = unj(row["risk_breakdown_json"], {})
        alert["attack"] = unj(row["attack_json"], [])
        rule = db.one("SELECT yaml FROM rules WHERE tenant_id=? AND rule_key=?", (tenant_id, row["rule_key"]))
        rule_doc: dict[str, Any] = {}
        if rule:
            import yaml as _yaml
            try:
                rule_doc = _yaml.safe_load(rule["yaml"]) or {}
            except _yaml.YAMLError:
                rule_doc = {}
        context = {"alert": alert,
                   "rule_response": str(rule_doc.get("response") or ""),
                   "rule_falsepositives": ", ".join(str(x) for x in (rule_doc.get("falsepositives") or [])),
                   "events": _alert_events(tenant_id, row["entity_json"])}
    elif task == "summarize_case":
        case_id = str(payload.get("case_id", ""))
        row = db.one("SELECT * FROM incidents WHERE tenant_id=? AND id=?", (tenant_id, case_id))
        if not row:
            raise HTTPException(status_code=404, detail="case not found")
        context = {"case": {
            "case_no": row["case_no"], "title": row["title"], "severity": row["severity"],
            "status": row["status"], "assignee": row["assignee"], "summary": row["summary"],
            "alerts": [{"title": a["title"], "severity": a["severity"]} for a in db.query(
                "SELECT a.title, a.severity FROM incident_alerts ia JOIN alerts a ON a.id=ia.alert_id"
                " WHERE ia.incident_id=? LIMIT 20", (case_id,))],
            "tasks": db.query("SELECT title, status FROM tasks WHERE incident_id=? LIMIT 30", (case_id,)),
            "evidence": db.query("SELECT name, sha256 FROM evidence WHERE incident_id=? LIMIT 30", (case_id,)),
            "timeline": db.query("SELECT kind, message FROM timeline WHERE incident_id=? ORDER BY id DESC LIMIT 20",
                                 (case_id,)),
            "comments": db.query("SELECT body FROM comments WHERE incident_id=? ORDER BY id DESC LIMIT 10",
                                 (case_id,)),
        }}
    elif task == "report_summary":
        from .pipeline import stats
        context = {"stats": stats(tenant_id)}
    elif task == "draft_rule":
        context = {"description": str(payload.get("description", ""))[:800],
                   "example_event": payload.get("example_event") or {}}
    else:
        context = {"context": str(payload.get("context", ""))[:4000],
                   "question": str(payload.get("question", ""))[:600]}
    model = str(payload.get("model", "")) or _tenant_model(tenant_id)
    result = ai_runtime.run_task(task, context, model=model or None)
    if result.get("ok") and task in ("draft_rule", "generate_playbook"):
        from .authoring import SAMPLE, stage
        import re as regex
        import yaml as parser
        kind = "rule" if task == "draft_rule" else "playbook"
        content = regex.sub(r"^\s*```(?:yaml)?\s*|\s*```\s*$", "", str(result["content"]))
        example = payload.get("example_event") or {"event_type": "process_start", "data": {}}
        tests = ({"positive": example, "negative": {"event_type": "generic", "data": {}}}
                 if kind == "rule" else {"positive": SAMPLE})
        try:
            staged = stage(user, kind, {"yaml": content, "samples": tests, "model": result.get("model")},
                           ai=True, prompt=str(context))
            result.update(revision=staged["id"], status="test", tests=staged["result"])
        except (ValueError, TypeError, parser.YAMLError, RecursionError, OverflowError, KeyError, AttributeError):
            result.update(ok=False, content="Draft invalid. Continue in the manual editor.")
    audit(tenant_id, user["email"], "ai.assist", target=task,
          outcome="withheld" if not result.get("ok") and result.get("guardrail") else "success",
          detail={"model": result.get("model"), "ok": result.get("ok"), "fallback": result.get("fallback")})
    gate = result.get("guardrail") or {}
    if gate.get("verdict") == "block":
        try:
            from .pipeline import ingest_event
            ingest_event(tenant_id, "ai-guardrail", {
                "event_type": "ai_guardrail_violation", "source": "ai-guardrail",
                "data": {"hostname": "local-ai", "username": user["email"], "tool": task,
                         "model": str(result.get("model") or ""), "verdict": gate.get("verdict"),
                         "risk": gate.get("risk"), "reasons": gate.get("reasons") or []}},
                actor=f"ai:{user['email']}")
            audit(tenant_id, user["email"], "ai.guardrail.alert", target=task, outcome="warning",
                  detail={"reasons": gate.get("reasons") or []})
        except Exception:
            pass
    result["task"] = task
    result["disclaimer"] = "AI output is a suggestion. Verify it. It cannot run actions."
    return result


def _tenant_model(tenant_id: str) -> str:
    row = get_db().required("SELECT settings_json FROM tenants WHERE id=?", (tenant_id,))
    return str(unj(row["settings_json"], {}).get("llm_model", "") or "")


def _alert_events(tenant_id: str, entity_json: str) -> list[dict[str, Any]]:
    entity = unj(entity_json, {})
    clauses, params = [], [tenant_id]
    if entity.get("host"):
        clauses.append("json_extract(normalized_json,'$.host.name')=?")
        params.append(entity["host"])
    if entity.get("user"):
        clauses.append("json_extract(normalized_json,'$.user.name')=?")
        params.append(entity["user"])
    if not clauses:
        return []
    rows = get_db().query(
        "SELECT event_type, ts, raw_json FROM events WHERE tenant_id=? AND (" + " OR ".join(clauses) + ")"
        " ORDER BY id DESC LIMIT 5", tuple(params))
    return [{"event_type": r["event_type"], "ts": r["ts"], "raw": unj(r["raw_json"], {})} for r in rows]


# ------------------------------------------------------------------ red authorisation revoke
@router.patch("/red/authorizations/{auth_id}")
def revoke_authorization(auth_id: str, payload: dict, request: Request) -> dict:
    user = require("admin")(request)
    db = get_db()
    row = db.one("SELECT * FROM red_authorizations WHERE tenant_id=? AND id=?", (user["tenant_id"], auth_id))
    if not row:
        raise HTTPException(status_code=404, detail="authorisation not found")
    if payload.get("status", "revoked") not in ("revoked", "expired"):
        raise HTTPException(status_code=422, detail="status must be revoked or expired")
    db.execute("UPDATE red_authorizations SET status=? WHERE id=?", (payload.get("status", "revoked"), auth_id))
    audit(user["tenant_id"], user["email"], "red.authorization.revoke", target=auth_id)
    return {"ok": True}
