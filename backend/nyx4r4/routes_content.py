"""Detections, intel, SOAR, AI security, modes, purple, reports, DLP, deception."""
from __future__ import annotations

from hashlib import sha256
import re
import uuid
from datetime import datetime, timezone
from typing import Any

import yaml
from fastapi import APIRouter, Header, HTTPException, Request
from fastapi.responses import Response

from .auth import require
from . import authoring
from .compliance import summary_by_framework
from .config import settings
from .db import get_db, j, unj
from .detection import match_selection, parse_condition, parse_rule, reload_engines
from .guardrail import analyze, check_mcp_call, data_classification, record_call
from .models import ROLE_RANK, Role
from .pipeline import normalize
from .purple import CATALOG, coverage, plan
from .security import audit, utcnow
from .soar import PlaybookError, approve_run, parse_playbook, run_playbook
from . import reports as reports_mod

router = APIRouter(prefix="/api", tags=["content"])
router.include_router(authoring.router)
from . import signals
router.include_router(signals.router)


def _optional_expiry(value: Any) -> str | None:
    """Validate an optional ISO-8601 timestamp and normalise it to UTC Z form."""
    if value in (None, ""):
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise HTTPException(status_code=422, detail="expires_at must be an ISO-8601 timestamp")
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _strict_bool(value: Any, default: bool) -> bool:
    """Read a JSON boolean strictly; reject strings and other types."""
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    raise HTTPException(status_code=422, detail="value must be true or false")


# ------------------------------------------------------------------ rules
@router.get("/rules")
def list_rules(request: Request) -> dict:
    user = require("read")(request)
    from .watch import criteria
    clauses = ["tenant_id=?"]
    params = [user["tenant_id"]]
    criteria(request, clauses, params, rules=True)
    rows = get_db().query("SELECT * FROM rules WHERE " + " AND ".join(clauses) + " ORDER BY rule_key", params)
    from .replay import bundled
    reference = bundled()
    rules = []
    for row in rows:
        rule = yaml.safe_load(row["yaml"]) or {}
        result = reference.get(row["rule_key"])
        if result and result["digest"] != sha256(row["yaml"].encode()).hexdigest():
            result = None
        rules.append({
            "replay": result, "quality": rule.get("quality", "unrated"),
            "key": row["rule_key"], "name": row["name"], "level": row["level"], "status": row["status"],
            "attack": unj(row["attack_json"], []), "updated_at": row["updated_at"],
            "logsource": (rule.get("logsource") or {}), "description": rule.get("description", ""),
            "falsepositives": rule.get("falsepositives", []), "response": rule.get("response", ""),
            "yaml": row["yaml"],
        })
    return {"rules": rules}


def _validate_rule_text(text: str) -> dict:
    try:
        rule = parse_rule(text)
    except (ValueError, yaml.YAMLError) as exc:
        raise HTTPException(status_code=422, detail=f"invalid rule: {exc}")
    return rule


@router.post("/rules")
def create_rule(payload: dict, request: Request) -> dict:
    user = require("admin")(request)
    text = str(payload.get("yaml", ""))
    rule = _validate_rule_text(text)
    status = "published" if _strict_bool(payload.get("publish"), False) else "draft"
    if status == "published":
        tests = payload.get("tests")
        if not isinstance(tests, dict) or not tests.get("positive") or not tests.get("negative"):
            raise HTTPException(status_code=422, detail="publish requires positive and negative test events")
        pos = _run_rule_test(rule, tests["positive"], expect=True)
        _run_rule_test(rule, tests["negative"], expect=False)
    else:
        pos = None
    db = get_db()
    if db.one("SELECT id FROM rules WHERE tenant_id=? AND rule_key=?", (user["tenant_id"], rule["key"])):
        raise HTTPException(status_code=409, detail="rule key already exists")
    db.execute(
        "INSERT INTO rules (id, tenant_id, rule_key, name, level, status, yaml, attack_json, created_by,"
        " created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (str(uuid.uuid4()), user["tenant_id"], rule["key"], rule["name"], rule["level"], status, text,
         j(rule.get("attack", [])), user["email"], utcnow(), utcnow()),
    )
    reload_engines()
    audit(user["tenant_id"], user["email"], "rule.create", target=rule["key"],
          detail={"status": status, "positive": bool(pos and pos.get("matched"))})
    return {"ok": True, "key": rule["key"], "status": status}


@router.put("/rules/{key}")
def update_rule(key: str, payload: dict, request: Request) -> dict:
    user = require("admin")(request)
    db = get_db()
    row = db.one("SELECT * FROM rules WHERE tenant_id=? AND rule_key=?", (user["tenant_id"], key))
    if not row:
        raise HTTPException(status_code=404, detail="rule not found")
    text = str(payload.get("yaml", row["yaml"]))
    rule = _validate_rule_text(text)
    if rule["key"] != key:
        raise HTTPException(422, "rule key must match the stored rule")
    status = payload.get("status", row["status"])
    if status not in ("draft", "test", "review", "published", "deprecated"):
        raise HTTPException(status_code=422, detail="invalid rule status")
    if status == "published":
        tests = payload.get("tests")
        if not isinstance(tests, dict) or not tests:
            raise HTTPException(status_code=422,
                                detail="publish needs positive and negative test events")
        if not tests.get("positive") or not tests.get("negative"):
            raise HTTPException(status_code=422, detail="tests.positive and tests.negative are required")
        _run_rule_test(rule, tests["positive"], expect=True)
        _run_rule_test(rule, tests["negative"], expect=False)
    db.execute("UPDATE rules SET name=?, level=?, status=?, yaml=?, attack_json=?, updated_at=? WHERE id=?",
               (rule["name"], rule["level"], status, text, j(rule.get("attack", [])), utcnow(), row["id"]))
    reload_engines()
    audit(user["tenant_id"], user["email"], "rule.update", target=key, detail={"status": status})
    return {"ok": True, "status": status}


@router.delete("/rules/{key}")
def delete_rule(key: str, request: Request) -> dict:
    user = require("admin")(request)
    db = get_db()
    row = db.one("SELECT * FROM rules WHERE tenant_id=? AND rule_key=?", (user["tenant_id"], key))
    if not row:
        raise HTTPException(status_code=404, detail="rule not found")
    db.execute("UPDATE rules SET status='deprecated', updated_at=? WHERE id=?", (utcnow(), row["id"]))
    reload_engines()
    audit(user["tenant_id"], user["email"], "rule.deprecate", target=key)
    return {"ok": True, "status": "deprecated"}


def _test_normalize(raw: dict[str, Any]) -> dict[str, Any]:
    event_type = str(raw.get("event_type", "generic"))
    source = str(raw.get("source", "test"))
    if isinstance(raw.get("data"), dict):
        raw = {**raw["data"], "event_type": event_type, "source": source}
    return normalize(raw, source, event_type, utcnow())


def _run_rule_test(rule: dict[str, Any], raw: dict[str, Any], *, expect: bool) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise HTTPException(status_code=422, detail="each test event must be an object")
    normalized = _test_normalize(raw)
    detection = rule["detection"]
    names = [k for k in detection if k != "condition"]
    try:
        results = {name: match_selection(detection[name], normalized) for name in names}
        condition = parse_condition(detection["condition"], names)
        hit = condition(results)
    except (ValueError, KeyError, re.error) as exc:
        raise HTTPException(status_code=422, detail=f"rule test error: {exc}")
    if hit is not expect:
        raise HTTPException(status_code=422,
                            detail=f"rule test failed: expected match={expect}, got {hit}")
    return {"matched": hit, "selections": results, "normalized": normalized}


@router.post("/rules/{key}/test")
def test_rule(key: str, payload: dict, request: Request) -> dict:
    user = require("investigate")(request)
    db = get_db()
    row = db.one("SELECT * FROM rules WHERE tenant_id=? AND rule_key=?", (user["tenant_id"], key))
    if not row:
        raise HTTPException(status_code=404, detail="rule not found")
    rule = _validate_rule_text(str(payload.get("yaml") or row["yaml"]))
    raw = payload.get("event")
    if not isinstance(raw, dict):
        raise HTTPException(status_code=422, detail="event is required")
    normalized = _test_normalize(raw)
    detection = rule["detection"]
    names = [k for k in detection if k != "condition"]
    try:
        results = {name: match_selection(detection[name], normalized) for name in names}
        hit = parse_condition(detection["condition"], names)(results)
    except (ValueError, KeyError, re.error) as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return {"matched": hit, "selections": results, "normalized": normalized}


@router.post("/rules/{key}/publish")
def publish_rule(key: str, payload: dict, request: Request) -> dict:
    user = require("admin")(request)
    db = get_db()
    row = db.one("SELECT * FROM rules WHERE tenant_id=? AND rule_key=?", (user["tenant_id"], key))
    if not row:
        raise HTTPException(status_code=404, detail="rule not found")
    rule = _validate_rule_text(row["yaml"])
    tests = payload.get("tests")
    if not isinstance(tests, dict) or not tests.get("positive") or not tests.get("negative"):
        raise HTTPException(status_code=422, detail="publish requires positive and negative test events")
    pos = _run_rule_test(rule, tests["positive"], expect=True)
    _run_rule_test(rule, tests["negative"], expect=False)
    db.execute("UPDATE rules SET status='published', tests_json=?, updated_at=? WHERE id=?",
               (j(tests), utcnow(), row["id"]))
    reload_engines()
    audit(user["tenant_id"], user["email"], "rule.publish", target=key,
          detail={"positive": pos["matched"]})
    return {"ok": True, "status": "published"}


# ------------------------------------------------------------------ intel & suppressions
@router.get("/indicators")
def list_indicators(request: Request) -> dict:
    user = require("read")(request)
    rows = get_db().query("SELECT * FROM indicators WHERE tenant_id=? ORDER BY created_at DESC LIMIT 500",
                          (user["tenant_id"],))
    for row in rows:
        row["tags"] = unj(row["tags_json"], [])
    return {"indicators": rows}


@router.post("/indicators")
def add_indicator(payload: dict, request: Request) -> dict:
    user = require("investigate")(request)
    kind = payload.get("ioc_type")
    value = str(payload.get("value", "")).strip()[:512]
    from .fingerprints import PATTERNS
    if kind in ("ja3","ja4"):
        value=value.lower()
        if not re.fullmatch(PATTERNS[kind],value):
            raise HTTPException(422,"Invalid TLS fingerprint")
    if kind not in ("ip", "domain", "url", "sha256", "md5", "email", "filename","ja3","ja4") or not value:
        raise HTTPException(status_code=422, detail="valid ioc_type and value are required")
    try:
        confidence = max(0.0, min(1.0, float(payload.get("confidence", 0.5))))
    except (TypeError, ValueError):
        raise HTTPException(status_code=422, detail="confidence must be a number between 0 and 1")
    db = get_db()
    existing = db.one("SELECT id FROM indicators WHERE tenant_id=? AND ioc_type=? AND value=?",
                      (user["tenant_id"], kind, value))
    if existing:
        return {"ok": True, "id": existing["id"], "existing": True}
    ioc_id = str(uuid.uuid4())
    tags = payload.get("tags", [])
    tags = [str(t)[:80] for t in tags[:20]] if isinstance(tags, list) else []
    expires_at = _optional_expiry(payload.get("expires_at"))
    db.execute(
        "INSERT INTO indicators (id, tenant_id, ioc_type, value, confidence, source, tags_json, expires_at,"
        " created_at) VALUES (?,?,?,?,?,?,?,?,?)",
        (ioc_id, user["tenant_id"], kind, value, confidence,
         str(payload.get("source", "manual"))[:80], j(tags), expires_at, utcnow()))
    audit(user["tenant_id"], user["email"], "intel.add", target=ioc_id, detail={"type": kind, "value": value})
    prior = signals.drain(user["tenant_id"],ioc_id)
    return {"ok": True, "id": ioc_id,"prior_matches":prior}


@router.delete("/indicators/{indicator_id}")
def delete_indicator(indicator_id: str, request: Request) -> dict:
    user = require("investigate")(request)
    db = get_db()
    db.execute("DELETE FROM indicators WHERE tenant_id=? AND id=?", (user["tenant_id"], indicator_id))
    return {"ok": True}


@router.get("/suppressions")
def list_suppressions(request: Request) -> dict:
    user = require("read")(request)
    rows = get_db().query("SELECT * FROM suppressions WHERE tenant_id=? ORDER BY created_at DESC",
                          (user["tenant_id"],))
    for row in rows:
        row["match"] = unj(row["match_json"], {})
    return {"suppressions": rows}


@router.post("/suppressions")
def add_suppression(payload: dict, request: Request) -> dict:
    user = require("investigate")(request)
    rule_key = str(payload.get("rule_key", "")).strip()
    reason = str(payload.get("reason", "")).strip()
    if not rule_key or not reason:
        raise HTTPException(status_code=422, detail="rule_key and reason are required")
    match = payload.get("match", {})
    if not isinstance(match, dict):
        raise HTTPException(status_code=422, detail="match must be an object of entity field to value")
    sup_id = str(uuid.uuid4())
    expires_at = _optional_expiry(payload.get("expires_at"))
    get_db().execute(
        "INSERT INTO suppressions (id, tenant_id, rule_key, match_json, reason, expires_at, created_by, created_at)"
        " VALUES (?,?,?,?,?,?,?,?)",
        (sup_id, user["tenant_id"], rule_key, j(match), reason[:300],
         expires_at, user["email"], utcnow()))
    audit(user["tenant_id"], user["email"], "suppression.add", target=sup_id,
          detail={"rule": rule_key, "expires_at": expires_at})
    return {"ok": True, "id": sup_id}


@router.delete("/suppressions/{suppression_id}")
def delete_suppression(suppression_id: str, request: Request) -> dict:
    user = require("investigate")(request)
    get_db().execute("DELETE FROM suppressions WHERE tenant_id=? AND id=?", (user["tenant_id"], suppression_id))
    return {"ok": True}


# ------------------------------------------------------------------ SOAR
@router.get("/playbooks")
def list_playbooks(request: Request) -> dict:
    user = require("read")(request)
    rows = get_db().query("SELECT * FROM playbooks WHERE tenant_id=? ORDER BY playbook_key", (user["tenant_id"],))
    items = []
    for row in rows:
        parsed = yaml.safe_load(row["yaml"]) or {}
        items.append({"key": row["playbook_key"], "name": row["name"], "version": row["version"],
                      "status": row["status"], "trigger": parsed.get("trigger", "manual"),
                      "requires_entity": parsed.get("requires_entity", []),
                      "description": parsed.get("description", ""),
                      "steps": [{"id": s.get("id"), "action": s.get("action")}
                                for s in parsed.get("steps", [])],
                      "yaml": row["yaml"]})
    return {"playbooks": items}


@router.get("/playbooks/{key}")
def get_playbook(key: str, request: Request) -> dict:
    user = require("read")(request)
    row = get_db().one("SELECT * FROM playbooks WHERE tenant_id=? AND playbook_key=?", (user["tenant_id"], key))
    if not row:
        raise HTTPException(status_code=404, detail="playbook not found")
    return {"key": row["playbook_key"], "name": row["name"], "yaml": row["yaml"], "version": row["version"]}


@router.post("/playbooks")
def import_playbook(payload: dict, request: Request) -> dict:
    user = require("admin")(request)
    text = str(payload.get("yaml", ""))
    try:
        pb = parse_playbook(text)
    except PlaybookError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    db = get_db()
    existing = db.one("SELECT id FROM playbooks WHERE tenant_id=? AND playbook_key=?",
                      (user["tenant_id"], pb["key"]))
    if existing:
        db.execute("UPDATE playbooks SET name=?, yaml=?, version=version+1, updated_at=? WHERE id=?",
                   (pb["name"], text, utcnow(), existing["id"]))
    else:
        db.execute(
            "INSERT INTO playbooks (id, tenant_id, playbook_key, name, yaml, version, status, created_by,"
            " created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (str(uuid.uuid4()), user["tenant_id"], pb["key"], pb["name"], text, int(pb.get("version", 1)),
             "active", user["email"], utcnow(), utcnow()))
    audit(user["tenant_id"], user["email"], "playbook.import", target=pb["key"])
    return {"ok": True, "key": pb["key"]}


@router.post("/playbooks/{key}/run")
def execute_playbook(key: str, payload: dict, request: Request) -> dict:
    user = require("respond")(request)
    dry_run = _strict_bool(payload.get("dry_run"), True)
    params = payload.get("params") or {}
    if not isinstance(params, dict):
        raise HTTPException(status_code=422, detail="params must be an object")
    alert_id = payload.get("alert_id")
    if alert_id is not None and not isinstance(alert_id, str):
        raise HTTPException(status_code=422, detail="alert_id must be a string")
    try:
        if not dry_run and alert_id:
            linked=get_db().one("SELECT id FROM alerts WHERE tenant_id=? AND id=?",(user["tenant_id"],alert_id))
            if not linked:raise HTTPException(404,"Alert not found")
            audit(user["tenant_id"],user["email"],"soar.authorize",key,
                  detail={"alert":alert_id,"trust":"untrusted","authorization":"explicit run"})
        result = run_playbook(user["tenant_id"], key, actor=user["email"], dry_run=bool(dry_run),
                              alert_id=alert_id or None, params=params)
    except PlaybookError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return result


@router.get("/runs")
def list_runs(request: Request) -> dict:
    user = require("read")(request)
    rows = get_db().query("SELECT * FROM runs WHERE tenant_id=? ORDER BY started_at DESC LIMIT 100",
                          (user["tenant_id"],))
    for row in rows:
        row["steps"] = unj(row["steps_json"], [])
    return {"runs": rows}


@router.get("/runs/{run_id}")
def get_run(run_id: str, request: Request) -> dict:
    user = require("read")(request)
    row = get_db().one("SELECT * FROM runs WHERE tenant_id=? AND id=?", (user["tenant_id"], run_id))
    if not row:
        raise HTTPException(status_code=404, detail="run not found")
    row["steps"] = unj(row["steps_json"], [])
    return row


@router.post("/runs/{run_id}/approve")
def approve(run_id: str, payload: dict, request: Request) -> dict:
    user = require("approve")(request)
    approved = _strict_bool(payload.get("approved"), True)
    try:
        result = approve_run(user["tenant_id"], run_id, approver=user["email"], approver_id=user["id"],
                             approved=approved)
    except PlaybookError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return result


# ------------------------------------------------------------------ AI security
def _ai_overview(tenant_id: str) -> dict:
    db = get_db()
    calls = db.query("SELECT * FROM ai_calls WHERE tenant_id=? ORDER BY created_at DESC LIMIT 20", (tenant_id,))
    for call in calls:
        call["reasons"] = unj(call["reasons_json"], [])
    assets = db.query("SELECT * FROM ai_assets WHERE tenant_id=? ORDER BY created_at DESC", (tenant_id,))
    mcp = db.query("SELECT * FROM mcp_servers WHERE tenant_id=? ORDER BY name", (tenant_id,))
    for server in mcp:
        server["manifest"] = unj(server["manifest_json"], {})
        server["tool_perms"] = unj(server["tool_perms_json"], {})
    return {
        "calls": calls,
        "assets": assets,
        "mcp_servers": mcp,
        "counts": {
            "calls": db.required("SELECT COUNT(*) c FROM ai_calls WHERE tenant_id=?", (tenant_id,))["c"],
            "flagged": db.required("SELECT COUNT(*) c FROM ai_calls WHERE tenant_id=? AND flagged=1", (tenant_id,))["c"],
            "shadow": db.required("SELECT COUNT(*) c FROM ai_assets WHERE tenant_id=? AND status='shadow'", (tenant_id,))["c"],
            "mcp": len(mcp),
        },
        "note": "Guardrails are deterministic heuristics, not a complete defence. "
                "Every verdict records the reasons that fired.",
    }


@router.get("/ai/overview")
def ai_overview(request: Request) -> dict:
    user = require("read")(request)
    return _ai_overview(user["tenant_id"])


@router.get("/ai/assets")
def ai_assets(request: Request) -> dict:
    user = require("read")(request)
    return {"assets": get_db().query("SELECT * FROM ai_assets WHERE tenant_id=? ORDER BY name",
                                     (user["tenant_id"],))}


@router.post("/ai/assets")
def add_ai_asset(payload: dict, request: Request) -> dict:
    user = require("investigate")(request)
    name = str(payload.get("name", "")).strip()
    if not name:
        raise HTTPException(status_code=422, detail="name is required")
    def opt(key: str, limit: int = 120) -> str | None:
        value = payload.get(key)
        return None if value is None else (str(value).strip()[:limit] or None)

    kind = str(payload.get("kind") or "agent")
    if kind not in ("model", "agent", "plugin", "vector_db", "api", "copilot"):
        raise HTTPException(status_code=422, detail="invalid AI asset kind")
    data_class = str(payload.get("data_class") or "internal")
    if data_class not in ("public", "internal", "confidential", "restricted"):
        raise HTTPException(status_code=422, detail="invalid data_class")
    asset_status = str(payload.get("status") or "approved")
    if asset_status not in ("approved", "pending", "shadow", "retired"):
        raise HTTPException(status_code=422, detail="invalid status")
    tools = payload.get("tools", [])
    tools = [str(t)[:80] for t in tools[:50]] if isinstance(tools, list) else []
    destinations = payload.get("destinations", [])
    destinations = [str(d)[:120] for d in destinations[:50]] if isinstance(destinations, list) else []
    asset_id = str(uuid.uuid4())
    get_db().execute(
        "INSERT INTO ai_assets (id, tenant_id, kind, name, provider, model, version, owner, data_class,"
        " tools_json, destinations_json, status, source, created_at, updated_at)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (asset_id, user["tenant_id"], kind, name[:120], opt("provider"),
         opt("model"), opt("version"), opt("owner"),
         data_class, j(tools),
         j(destinations), asset_status,
         opt("source") or "manual", utcnow(), utcnow()))
    audit(user["tenant_id"], user["email"], "ai.asset.add", target=asset_id)
    return {"id": asset_id}


@router.patch("/ai/assets/{asset_id}")
def update_ai_asset(asset_id: str, payload: dict, request: Request) -> dict:
    user = require("investigate")(request)
    db = get_db()
    asset = db.one("SELECT * FROM ai_assets WHERE tenant_id=? AND id=?", (user["tenant_id"], asset_id))
    if not asset:
        raise HTTPException(status_code=404, detail="asset not found")
    if payload.get("status") in ("approved", "pending", "shadow", "retired"):
        db.execute("UPDATE ai_assets SET status=?, updated_at=? WHERE id=?",
                   (payload["status"], utcnow(), asset_id))
    return {"ok": True}


@router.get("/ai/mcp")
def mcp_servers(request: Request) -> dict:
    user = require("read")(request)
    rows = get_db().query("SELECT * FROM mcp_servers WHERE tenant_id=? ORDER BY name", (user["tenant_id"],))
    for row in rows:
        row["manifest"] = unj(row["manifest_json"], {})
        row["tool_perms"] = unj(row["tool_perms_json"], {})
    return {"servers": rows}


@router.post("/ai/mcp")
def add_mcp(payload: dict, request: Request) -> dict:
    user = require("admin")(request)
    name = str(payload.get("name", "")).strip()
    if len(name) < 2:
        raise HTTPException(status_code=422, detail="name is too short")
    endpoint = payload.get("endpoint")
    endpoint = str(endpoint).strip()[:500] or None if endpoint not in (None, "") else None
    manifest = payload.get("manifest", {})
    tool_perms = payload.get("tool_perms", {})
    allowed = _strict_bool(payload.get("allowed"), True)
    server_id = str(uuid.uuid4())
    get_db().execute(
        "INSERT INTO mcp_servers (id, tenant_id, name, endpoint, manifest_json, tool_perms_json, status,"
        " allowed, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (server_id, user["tenant_id"], name[:120], endpoint,
         j(manifest if isinstance(manifest, dict) else {}),
         j(tool_perms if isinstance(tool_perms, dict) else {}),
         "active", 1 if allowed else 0, utcnow(), utcnow()))
    audit(user["tenant_id"], user["email"], "ai.mcp.add", target=server_id, detail={"name": name})
    return {"id": server_id}


@router.patch("/ai/mcp/{server_id}")
def update_mcp(server_id: str, payload: dict, request: Request) -> dict:
    user = require("admin")(request)
    with get_db().tx() as conn:
        conn.execute("BEGIN IMMEDIATE")
        server = conn.execute("SELECT * FROM mcp_servers WHERE tenant_id=? AND id=?", (user["tenant_id"], server_id)).fetchone()
        if not server:
            raise HTTPException(status_code=404, detail="MCP server not found")
        if "allowed" in payload:
            allowed = _strict_bool(payload.get("allowed"), True)
            conn.execute("UPDATE mcp_servers SET allowed=?, updated_at=? WHERE id=?",
                       (1 if allowed else 0, utcnow(), server_id))
        if "tool_perms" in payload and not isinstance(payload["tool_perms"], dict):
            raise HTTPException(422, "tool_perms must be an object")
        if isinstance(payload.get("tool_perms"), dict):
            conn.execute("UPDATE mcp_servers SET tool_perms_json=?, updated_at=? WHERE id=?",
                       (j(payload["tool_perms"]), utcnow(), server_id))
        audit(user["tenant_id"], user["email"], "ai.mcp.update", target=server_id, detail={"allowed": allowed if "allowed" in payload else None, "permissions_changed": "tool_perms" in payload}, transaction=conn)
        return {"ok": True}


@router.get("/ai/calls")
def ai_calls(request: Request, flagged: bool | None = None) -> dict:
    user = require("read")(request)
    sql = "SELECT * FROM ai_calls WHERE tenant_id=?"
    params: list[Any] = [user["tenant_id"]]
    if flagged:
        sql += " AND flagged=1"
    rows = get_db().query(sql + " ORDER BY created_at DESC LIMIT 200", params)
    for row in rows:
        row["reasons"] = unj(row["reasons_json"], [])
    return {"calls": rows}


@router.post("/ai/calls")
def ingest_ai_call(payload: dict, x_api_key: str | None = Header(default=None)) -> dict:
    from .routes_ops import _tenant_from_key
    tenant_id, label = _tenant_from_key(x_api_key)
    text = " ".join(str(payload.get(k, "")) for k in ("prompt", "output", "decision"))
    gate = analyze(text)
    mcp = check_mcp_call(tenant_id, payload.get("mcp_server"), payload.get("tool"))
    classification = data_classification(text)
    call_id = record_call(tenant_id, payload, gate, mcp, classification)
    return {"id": call_id, "verdict": gate["verdict"] if mcp["allowed"] else "block",
            "risk": gate["risk"], "reasons": gate["reasons"] + ([] if mcp["allowed"] else [mcp["reason"]]),
            "data_class": classification, "mcp_allowed": mcp["allowed"]}


@router.post("/ai/guardrail/analyze")
def guardrail_analyze(payload: dict, request: Request) -> dict:
    user = require("investigate")(request)
    text = str(payload.get("text", ""))
    result = analyze(text)
    mcp = check_mcp_call(user["tenant_id"], payload.get("mcp_server"), payload.get("tool"))
    result["mcp"] = mcp
    result["data_class"] = data_classification(text)
    return result


@router.get("/dlp/summary")
def dlp_summary(request: Request) -> dict:
    user = require("read")(request)
    db = get_db()
    rows = db.one("SELECT value_json FROM settings WHERE tenant_id=? AND key='dlp_policies'", (user["tenant_id"],))
    policies = unj(rows["value_json"], []) if rows else [
        {"name": "Payment card data", "pattern": "payment_card", "action": "alert", "enabled": True},
        {"name": "Private keys", "pattern": "private_key", "action": "alert", "enabled": True},
    ]
    flagged = db.query(
        "SELECT agent_name, tool, verdict, risk, reasons_json, created_at FROM ai_calls"
        " WHERE tenant_id=? AND flagged=1 ORDER BY created_at DESC LIMIT 50", (user["tenant_id"],))
    for row in flagged:
        row["reasons"] = unj(row["reasons_json"], [])
    host_row = db.one("SELECT value_json FROM settings WHERE tenant_id=? AND key='dlp_host_policies'",
                      (user["tenant_id"],))
    host_policies = unj(host_row["value_json"], []) if host_row else []
    return {"policies": policies, "host_policies": host_policies if isinstance(host_policies, list) else [],
            "findings": flagged,
            "note": "Host policies define monitored file types per host. Findings come from guardrail "
                    "analysis of recorded AI calls and DLP scans; agent-side file enforcement is a host policy."}


@router.post("/dlp/scan")
def dlp_scan(payload: dict, request: Request) -> dict:
    user = require("investigate")(request)
    text = str(payload.get("text", ""))
    host = str(payload.get("host") or "").strip()[:120]
    filename = str(payload.get("filename") or "").strip()[:300]
    from .privacy import scan
    try:
        preview,sarif=scan(text,payload.get("offline_range",""))
    except ValueError as exc:
        raise HTTPException(422,str(exc))
    result = analyze(text)
    policy = None
    matched_type = None
    row = get_db().one("SELECT value_json FROM settings WHERE tenant_id=? AND key='dlp_host_policies'",
                       (user["tenant_id"],))
    policies = unj(row["value_json"], []) if row else []
    if isinstance(policies, list):
        enabled = [p for p in policies if isinstance(p, dict) and p.get("enabled", True)]
        policy = next((p for p in enabled if host and p.get("host") == host), None) or \
            next((p for p in enabled if p.get("host") == "*"), None)
    if policy and filename:
        lower = filename.lower()
        types = [str(t).lower() for t in (policy.get("file_types") or [])]
        matched_type = next((t for t in types if t == "*" or lower.endswith(t.replace("*", ""))), None)
    findings = list(result["reasons"])
    findings.extend(sorted({item["ruleId"] for item in sarif["runs"][0]["results"]}))
    if matched_type and policy:
        findings.append(f"file type {matched_type} is monitored by host DLP policy {policy.get('name', '')}")
    sensitive = bool(sarif["runs"][0]["results"])
    if sensitive and result["verdict"]=="allow":
        result["verdict"]="review"
    return {"data_class": "restricted" if sensitive else data_classification(text), "findings": findings,
            "redacted_preview": analyze(preview)["redacted"][:500], "sarif":sarif,
            "verdict": result["verdict"],
            "host_policy": ({"host": policy.get("host"), "name": policy.get("name"),
                             "action": policy.get("action"), "file_types": policy.get("file_types"),
                             "matched_file_type": matched_type,
                             "action_required": policy.get("action") if matched_type else None}
                            if policy else None)}


# ------------------------------------------------------------------ modes, purple, red
def _mode(tenant_id: str) -> dict:
    return get_db().one("SELECT * FROM mode_state WHERE tenant_id=?", (tenant_id,)) or {
        "mode": "blue", "changed_at": utcnow(), "changed_by": "system"}


@router.get("/modes")
def get_modes(request: Request) -> dict:
    user = require("read")(request)
    db = get_db()
    auths = db.query("SELECT * FROM red_authorizations WHERE tenant_id=? ORDER BY created_at DESC",
                     (user["tenant_id"],))
    return {"mode": _mode(user["tenant_id"]), "red_capability_pack": settings.red_enabled,
            "authorizations": auths,
            "roles": {role.value: {"rank": ROLE_RANK[role]} for role in Role}}


@router.post("/modes")
def set_mode(payload: dict, request: Request) -> dict:
    user = require("admin")(request)
    mode = payload.get("mode")
    if mode not in ("blue", "purple", "red"):
        raise HTTPException(status_code=422, detail="Unsupported mode")
    db = get_db()
    if mode == "red":
        audit(user["tenant_id"], user["email"], "mode.change", outcome="denied")
        raise HTTPException(status_code=403, detail="Unsupported mode")
    db.execute("INSERT OR REPLACE INTO mode_state (tenant_id, mode, changed_at, changed_by) VALUES (?,?,?,?)",
               (user["tenant_id"], mode, utcnow(), user["email"]))
    audit(user["tenant_id"], user["email"], "mode.change", detail={"mode": mode,
                                                                "reason": str(payload.get("reason", ""))[:300]})
    return {"ok": True, "mode": mode}


@router.get("/red/authorizations")
def list_authorizations(request: Request) -> dict:
    user = require("read")(request)
    rows = get_db().query("SELECT * FROM red_authorizations WHERE tenant_id=? ORDER BY created_at DESC",
                          (user["tenant_id"],))
    return {"authorizations": rows, "capability_pack": settings.red_enabled}


@router.post("/red/authorizations")
def add_authorization(payload: dict, request: Request) -> dict:
    user = require("admin")(request)
    for field in ("scope", "operator", "reference", "expires_at"):
        if not payload.get(field):
            raise HTTPException(status_code=422, detail=f"{field} is required")
    try:
        expires = datetime.fromisoformat(str(payload["expires_at"]).replace("Z", "+00:00"))
    except ValueError:
        raise HTTPException(status_code=422, detail="expires_at must be an ISO-8601 timestamp")
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    if expires <= datetime.now(timezone.utc):
        raise HTTPException(status_code=422, detail="expires_at must be in the future")
    expires_at = expires.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    auth_id = str(uuid.uuid4())
    get_db().execute(
        "INSERT INTO red_authorizations (id, tenant_id, scope, operator, reference, exclusions, starts_at,"
        " expires_at, status, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (auth_id, user["tenant_id"], str(payload["scope"])[:2000], str(payload["operator"])[:120],
         str(payload["reference"])[:200],
         None if payload.get("exclusions") is None else str(payload["exclusions"])[:2000], utcnow(), expires_at,
         "active", utcnow()))
    audit(user["tenant_id"], user["email"], "red.authorization.add", target=auth_id,
          detail={"reference": payload["reference"]})
    return {"id": auth_id}


@router.get("/coverage")
@router.get("/purple/coverage")
def purple_coverage(request: Request) -> dict:
    user = require("read")(request)
    return coverage(user["tenant_id"])


@router.get("/purple/catalog")
def purple_catalog(request: Request) -> dict:
    require("read")(request)
    return {"catalog": CATALOG}


@router.post("/coverage/plan")
@router.post("/purple/plan")
def purple_plan(payload: dict, request: Request) -> dict:
    user = require("investigate")(request)
    if request.url.path.endswith("/purple/plan") and _mode(user["tenant_id"])["mode"] != "purple":
        raise HTTPException(status_code=409, detail="Use /api/coverage/plan for local validation")
    techniques = payload.get("technique_ids") or []
    if not isinstance(techniques, list) or not techniques:
        raise HTTPException(status_code=422, detail="technique_ids is required")
    try:
        result = plan(user["tenant_id"], [str(t) for t in techniques], authorized_scope=payload.get("scope"))
    except (ValueError, PermissionError) as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    audit(user["tenant_id"], user["email"], "purple.plan", detail={"techniques": techniques})
    return result


# ------------------------------------------------------------------ reports and compliance
@router.get("/reports")
def list_reports(request: Request) -> dict:
    user = require("read")(request)
    return {"reports": get_db().query(
        "SELECT id, kind, title, fmt, created_by, created_at FROM reports WHERE tenant_id=?"
        " ORDER BY created_at DESC LIMIT 100", (user["tenant_id"],))}


@router.post("/reports")
def create_report(payload: dict, request: Request) -> dict:
    user = require("investigate")(request)
    kind = str(payload.get("kind", "posture"))
    fmt = str(payload.get("format", "markdown"))
    if kind not in reports_mod.ALLOWED_KINDS:
        raise HTTPException(status_code=422, detail="unknown report kind")
    if fmt not in ("markdown", "html", "json", "csv"):
        raise HTTPException(status_code=422, detail="format must be markdown, html, json, or csv")
    return reports_mod.generate(user["tenant_id"], kind, actor=user["email"], fmt=fmt)


@router.get("/reports/{report_id}")
def get_report(report_id: str, request: Request) -> dict:
    user = require("read")(request)
    report = reports_mod.read_report(user["tenant_id"], report_id)
    if not report:
        raise HTTPException(status_code=404, detail="report not found")
    return report


@router.get("/reports/{report_id}/download")
def download_report(report_id: str, request: Request) -> Response:
    user = require("read")(request)
    report = reports_mod.read_report(user["tenant_id"], report_id)
    if not report:
        raise HTTPException(status_code=404, detail="report unavailable")
    data = report["content"].encode("utf-8")
    digest = sha256(data).hexdigest()
    audit(user["tenant_id"], user["email"], "report.download", target=report_id,
          detail={"sha256": digest, "bytes": len(data), "format": report["fmt"]})
    return Response(data, media_type="application/octet-stream", headers={
        "Content-Disposition": f'attachment; filename="nyxara-{digest[:16]}.{report["fmt"]}"',
        "Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff",
        "X-Content-SHA256": digest,
    })


@router.get("/compliance")
def compliance(request: Request) -> dict:
    user = require("read")(request)
    return summary_by_framework(user["tenant_id"])


# ------------------------------------------------------------------ deception
@router.get("/deception/tokens")
def list_tokens(request: Request) -> dict:
    user = require("read")(request)
    from .auth import capabilities_for
    manage = "admin" in capabilities_for(user["role"])
    tokens = get_db().query("SELECT * FROM canaries WHERE tenant_id=? ORDER BY created_at DESC",
                            (user["tenant_id"],))
    for token in tokens:
        token.update(get_db().one("SELECT host,location FROM canary_placement WHERE id=?",(token["id"],)) or {})
        if manage:
            token["url"] = f"{str(request.base_url).rstrip('/')}/deception/{token['token']}"
        else:
            token.pop("token")
            token.pop("created_by")
    return {"tokens": tokens, "can_manage": manage}


@router.post("/deception/tokens")
def add_token(payload: dict, request: Request) -> dict:
    import secrets
    user = require("admin")(request)
    kind = payload.get("kind", "canary_url")
    if kind not in ("canary_url", "canary_file", "fake_credential", "decoy_service", "dns"):
        raise HTTPException(422, "unsupported canary kind")
    host=str(payload.get("host") or "")[:120]
    location=str(payload.get("location") or "")[:240]
    label = str(payload.get("label") or "canary")[:80]
    token = {"id": str(uuid.uuid4()), "kind": kind, "label": label, "token": secrets.token_hex(20),
             "hits": 0, "created_at": utcnow(), "created_by": user["email"]}
    tenant = user["tenant_id"]
    with get_db().tx() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("SELECT count(*) FROM canaries WHERE tenant_id=?", (tenant,)).fetchone()[0] >= 1000:
            raise HTTPException(409, "tenant canary limit reached")
        conn.execute("INSERT INTO canaries(id,tenant_id,kind,label,token,created_at,created_by) VALUES(?,?,?,?,?,?,?)",
                     (token["id"], tenant, kind, label, token["token"], token["created_at"], user["email"]))
        conn.execute("INSERT INTO canary_placement VALUES(?,?,?)",(token["id"],host,location))
        token.update(host=host,location=location)
        token["embed"]={"canary_id":token["id"],"placement":location,"asset":host,
                        "credential":token["token"] if kind=="fake_credential" else None,
                        "link":f"/deception/{token['token']}"}
        audit(tenant, user["email"], "deception.token.create", target=token["id"], transaction=conn)
    return token


@router.delete("/deception/tokens/{token_id}")
def remove_token(token_id: str, request: Request) -> dict:
    user = require("admin")(request)
    with get_db().tx() as conn:
        if not conn.execute("DELETE FROM canaries WHERE tenant_id=? AND id=?",
                            (user["tenant_id"], token_id)).rowcount:
            raise HTTPException(404, "canary not found")
        audit(user["tenant_id"], user["email"], "deception.token.remove", target=token_id, transaction=conn)
    return {"ok": True}


canary_router = APIRouter()


@canary_router.get("/deception/{token}")
@canary_router.head("/deception/{token}")
def canary_hit(token: str, request: Request) -> Response:
    from .canary import observe
    observe(token, request)
    return Response("Not found", status_code=404, headers={"Cache-Control": "no-store"})


@canary_router.post("/deception")
def decoy_key(request: Request, x_api_key: str = Header(default="")) -> Response:
    from .canary import observe
    observe(x_api_key, request, credential=True)
    return Response("Not found", status_code=404, headers={"Cache-Control": "no-store"})


@router.post("/deception/dns")
def dns_observation(payload: dict, request: Request) -> dict:
    """Import an observation from an operator's own authoritative resolver log."""
    from .canary import record
    from ipaddress import ip_address
    user = require("admin")(request)
    key = str(payload.get("query", "")).split(".", 1)[0].lower()
    item = get_db().one("SELECT * FROM canaries WHERE tenant_id=? AND token=? AND kind='dns'",
                        (user["tenant_id"], key))
    if not item:
        raise HTTPException(404, "canary not found")
    try:
        resolver = str(ip_address(str(payload.get("resolver", ""))))
    except ValueError:
        raise HTTPException(422, "invalid resolver IP")
    return record(item, resolver, {"method": "DNS", "resolver": resolver}, actor=user["email"])


@router.get("/visibility")
def visibility(request: Request) -> dict:
    """Bound by arrival order so delayed events cannot age out of the sample."""
    user = require("read")(request)
    rows = get_db().query(
        "SELECT ts,ingest_at,source,category FROM events WHERE tenant_id=? ORDER BY id DESC LIMIT 1000",
        (user["tenant_id"],))
    now = datetime.now(timezone.utc)
    sources: dict[str, dict] = {}
    categories = set()
    for row in rows:
        categories.add(row["category"])
        item = sources.setdefault(row["source"], dict(source=row["source"], count=0, invalid=0,
                                                      skew=0, last=row["ingest_at"], stale=False))
        item["count"] += 1
        try:
            arrival, observed = (datetime.fromisoformat(row[k].replace("Z", "+00:00"))
                                 for k in ("ingest_at", "ts"))
            if item["count"] == 1:
                item["stale"] = (now - arrival).total_seconds() > 3600
            if abs((arrival - observed).total_seconds()) > 300:
                item["skew"] += 1
        except (TypeError, ValueError, OverflowError):
            item["invalid"] += 1
    return {"sample": len(rows), "sources": list(sources.values()), "categories": sorted(categories)}


@router.get("/display")
def display(request: Request) -> dict:
    user = require("read")(request)
    row = get_db().one("SELECT value_json FROM settings WHERE tenant_id=? AND key=?",
                       (user["tenant_id"], "display." + user["id"]))
    return unj(row["value_json"], {}) if row else {}


@router.put("/display")
def save_display(payload: dict, request: Request) -> dict:
    user = require("read")(request)
    if (set(payload) != {"theme", "accent", "intent"}
            or payload["theme"] not in ("dark", "contrast", "light", "system")
            or payload["intent"] not in ("lab", "direct")
            or not isinstance(payload["accent"], str)
            or not re.fullmatch(r"#[a-fA-F0-9]{6}", payload["accent"])):
        raise HTTPException(422, "Invalid display preferences")
    with get_db().tx() as conn:
        conn.execute("INSERT OR REPLACE INTO settings(tenant_id,key,value_json,updated_at) VALUES(?,?,?,?)",
                     (user["tenant_id"], "display." + user["id"], j(payload), utcnow()))
        audit(user["tenant_id"], user["email"], "display.update", target=user["id"], transaction=conn)
    return payload
