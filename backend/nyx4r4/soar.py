"""SOAR engine.

Playbooks are YAML, versioned, tenant-scoped, and executed by a typed action
catalog. There is no shell, no arbitrary command, and no network call outside a
declared connector. High-impact actions are approval-gated by a different
authorized user, support dry-run with a blast-radius preview, and every run is
recorded in the audit chain.
"""
from __future__ import annotations

import hashlib
import re
import uuid
from typing import Any

import yaml

from .db import get_db, j, unj
from .security import audit, utcnow
from . import reports as reports_mod

# action -> metadata. "impact" drives approval and confirmation requirements.
ACTIONS: dict[str, dict[str, Any]] = {
    "enrich_indicator": {
        "impact": "none", "description": "Look up an indicator in local threat intelligence and return context.",
        "params": {"type": "str", "value": "str"},
    },
    "lookup_asset": {
        "impact": "none", "description": "Return asset posture (criticality, tags, agents) for a host or IP.",
        "params": {"host": "str"},
    },
    "lookup_identity": {
        "impact": "none", "description": "Return identity posture and recent authentication context.",
        "params": {"username": "str"},
    },
    "block_indicator": {
        "impact": "high", "description": "Add an IP, domain, or hash to the tenant block list and match it on ingest.",
        "params": {"type": "str", "value": "str"},
    },
    "isolate_host": {
        "impact": "high", "description": "Add an isolated tag to the local asset. Endpoint networking stays unchanged.",
        "params": {"host": "str"},
    },
    "disable_user": {
        "impact": "high", "description": "Mark the local identity disabled. Directory accounts and sessions are unchanged.",
        "params": {"username": "str"},
    },
    "quarantine_file": {
        "impact": "high", "description": "Record a quarantine request in this run. No file is moved.",
        "params": {"host": "str", "path": "str", "sha256": "str?"},
    },
    "collect_artifact": {
        "impact": "medium", "description": "Record a collection request. No evidence is retrieved.",
        "params": {"host": "str", "artifact": "str", "reason": "str"},
    },
    "create_case": {
        "impact": "low", "description": "Open a new case and link the supplied alert.",
        "params": {"title": "str", "severity": "str", "verify": "str?", "follow_up": "str?"},
    },
    "notify": {
        "impact": "none", "description": "Record the proposed message in this run. No delivery occurs.",
        "params": {"channel": "str", "message": "str"},
    },
    "generate_report": {
        "impact": "none", "description": "Generate a report artifact.",
        "params": {"kind": "str"},
    },
    "request_approval": {
        "impact": "high", "description": "Pause the run and wait for a second authorized user.",
        "params": {"reason": "str"},
    },
}

HIGH_IMPACT = {"high"}
DANGEROUS_TARGET_TAGS = {"protected", "domain-controller", "hypervisor"}


class PlaybookError(ValueError):
    pass


def parse_playbook(text: str) -> dict[str, Any]:
    pb = yaml.safe_load(text)
    if not isinstance(pb, dict):
        raise PlaybookError("playbook must be a YAML mapping")
    for key in ("key", "name", "steps"):
        if key not in pb:
            raise PlaybookError(f"playbook missing '{key}'")
    for key in ("key", "name"):
        if not isinstance(pb[key], str) or not pb[key].strip():
            raise PlaybookError(f"playbook '{key}' must be non-empty text")
    steps = pb["steps"]
    if not isinstance(steps, list) or not steps:
        raise PlaybookError("playbook needs at least one step")
    seen: set[str] = set()
    for step in steps:
        if not isinstance(step, dict) or "action" not in step:
            raise PlaybookError("each step needs an action")
        if "id" not in step:
            raise PlaybookError("each step needs an id")
        step_id = step["id"]
        if not isinstance(step_id, str) or not step_id.strip():
            raise PlaybookError("each step id must be non-empty text")
        if step_id in seen:
            raise PlaybookError(f"duplicate step id '{step_id}'")
        seen.add(step_id)
        if not isinstance(step["action"], str) or step["action"] not in ACTIONS:
            raise PlaybookError(f"unknown action '{step['action']}'")
        for field in ("params", "with"):
            if field in step and step[field] is not None and not isinstance(step[field], dict):
                raise PlaybookError(f"step '{step_id}' {field} must be a mapping")
        if step["action"] == "request_approval" and len(steps) == 1:
            raise PlaybookError("approval step alone does nothing")
    required = pb.get("requires_entity", [])
    if not isinstance(required, list) or any(
        field not in ("host", "user", "ip", "domain", "file", "process") for field in required
    ):
        raise PlaybookError("requires_entity must be a list of supported alert entity fields")
    if pb.get("version") is None:
        pb["version"] = 1
    if not isinstance(pb["version"], int) or isinstance(pb["version"], bool) or pb["version"] < 1:
        raise PlaybookError("playbook version must be a positive whole number")
    return pb


def _render(value: Any, ctx: dict[str, Any]) -> Any:
    """Resolve `{{path.to.value}}` placeholders against the run context."""
    if isinstance(value, dict):
        return {k: _render(v, ctx) for k, v in value.items()}
    if isinstance(value, list):
        return [_render(v, ctx) for v in value]
    if isinstance(value, str):
        def repl(match: re.Match[str]) -> str:
            path = match.group(1).strip()
            cur: Any = ctx
            for part in path.split("."):
                if isinstance(cur, dict) and part in cur:
                    cur = cur[part]
                else:
                    return ""
            return str(cur)
        return re.sub(r"\{\{\s*([\w.]+)\s*\}\}", repl, value)
    return value


def _step_params(step: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
    rendered = _render(step.get("params") or {}, ctx)
    extra = step.get("with") or {}
    if isinstance(extra, dict):
        rendered.update({k: v for k, v in extra.items() if k not in rendered})
    return rendered


def next_case_no(db: Any, tenant_id: str) -> str:
    """Next CASE-NNNNN number for a tenant, based on the highest number in use."""
    row = db.one("SELECT MAX(CAST(substr(case_no, 6) AS INTEGER)) AS n FROM incidents WHERE tenant_id=?",
                 (tenant_id,))
    return f"CASE-{(int(row['n']) if row and row.get('n') is not None else 0) + 1:05d}"


def blast_radius(tenant_id: str, action: str, params: dict[str, Any]) -> dict[str, Any]:
    """Preview what an action would touch, before anything happens."""
    db = get_db()
    targets: list[dict[str, Any]] = []
    warnings: list[str] = []
    if action in ("isolate_host", "quarantine_file", "collect_artifact"):
        host = str(params.get("host", ""))
        asset = db.one("SELECT * FROM assets WHERE tenant_id=? AND hostname=?", (tenant_id, host))
        if asset:
            tags = unj(asset["tags_json"], [])
            targets.append({"asset": asset["hostname"], "criticality": asset["criticality"], "tags": tags})
            if set(tags) & DANGEROUS_TARGET_TAGS:
                warnings.append(f"Target {host} is tagged {sorted(set(tags) & DANGEROUS_TARGET_TAGS)}; "
                                "isolation could interrupt critical services.")
            if asset["criticality"] == "critical":
                warnings.append(f"Target {host} has critical business criticality.")
        else:
            warnings.append(f"Host {host} is not a known asset.")
    elif action == "disable_user":
        username = str(params.get("username", ""))
        ident = db.one("SELECT * FROM identities WHERE tenant_id=? AND username=?", (tenant_id, username))
        if ident:
            targets.append({"identity": ident["username"], "privilege": ident["privilege"]})
            if ident["privilege"] in ("privileged", "admin"):
                warnings.append(f"Identity {username} is privileged; disabling it may break operations.")
        else:
            warnings.append(f"Identity {username} is not in the inventory.")
    elif action == "block_indicator":
        targets.append({"indicator": params.get("value"), "type": params.get("type")})
    if action == "quarantine_file":
        warnings.append("File quarantine requires independent approval. This step records a request only.")
    return {
        "action": action,
        "targets": targets,
        "warnings": warnings,
        "requires_approval": ACTIONS.get(action, {}).get("impact") in HIGH_IMPACT,
    }


def _fence(tenant_id,alert_id,params,preview):
    from .guardrail import analyze
    if not alert_id:
        return
    flagged=get_db().one("SELECT 1 FROM alert_events ae JOIN events e ON e.id=CAST(ae.event_id AS INTEGER) "
                         "WHERE ae.alert_id=? AND e.tenant_id=? AND coalesce(json_extract(e.normalized_json,'$.provenance.verdict'),'review') != 'allow' LIMIT 1",
                         (alert_id,tenant_id))
    preview["provenance"]="untrusted"
    if flagged or analyze(j(params))["verdict"]!="allow":
        preview["requires_approval"]=True
        preview["warnings"].append("Untrusted instructions or unclassified evidence. Independent approval required.")


def _step_preview(tenant_id: str, step: dict[str, Any], params: dict[str, Any]) -> dict[str, Any]:
    """Use the same target and approval rules before and after a run pauses."""
    preview = blast_radius(tenant_id, step["action"], params)
    preview["requires_approval"] = preview["requires_approval"] or bool(step.get("approval"))
    return preview


def create_case_in_transaction(conn, tenant_id, params, ctx, summary="Created by playbook"):
    """Shared low-impact case action. The caller owns the transaction and audit."""
    db = get_db()
    if ctx.get("alert_id") and not conn.execute(
        "SELECT 1 FROM alerts WHERE tenant_id=? AND id=?", (tenant_id, ctx["alert_id"])
    ).fetchone():
        raise PlaybookError("Alert unavailable")
    title = str(params.get("title", "SOAR case"))[:200] or "SOAR case"
    severity = str(params.get("severity", "medium")).lower()
    if severity not in ("informational", "low", "medium", "high", "critical"):
        severity = "medium"
    inc_id = str(uuid.uuid4())
    tasks = [params[k] for k in ("verify", "follow_up") if params.get(k)]
    if any(not isinstance(t, str) or not t.strip() or len(t) > 200 for t in tasks):
        raise PlaybookError("Case task must be 1 to 200 characters")
    for attempt in range(5):
        case_no = next_case_no(db, tenant_id)
        try:
            conn.execute(
                "INSERT INTO incidents (id, tenant_id, case_no, title, severity, status, assignee, summary,"
                " created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (inc_id, tenant_id, case_no, title, severity, "open", str(ctx.get("actor") or "")[:120] or None,
                 summary, utcnow(), utcnow()),
            )
            break
        except Exception as exc:
            if "UNIQUE" not in str(exc).upper() or attempt == 4:
                raise
    alert_id = ctx.get("alert_id")
    if alert_id:
        conn.execute("INSERT OR IGNORE INTO incident_alerts (incident_id, alert_id) VALUES (?,?)", (inc_id, alert_id))
    for task in tasks:
        conn.execute(
            "INSERT INTO tasks (id,tenant_id,incident_id,title,status,created_at,updated_at)"
            " VALUES (?,?,?,?,'open',?,?)",
            (str(uuid.uuid4()), tenant_id, inc_id, task, utcnow(), utcnow()))
    return {"incident_id": inc_id, "case_no": case_no}


def _apply_action(tenant_id: str, action: str, params: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
    """Apply local actions or record requests for external follow-up."""
    db = get_db()
    from .operations import protected_target
    if action in ("isolate_host", "quarantine_file", "collect_artifact", "block_indicator"):
        target = params.get("value") if action == "block_indicator" else params.get("host")
        if protected_target(tenant_id, str(target or "")):
            raise PlaybookError("OT/ICS asset is monitor-only")
    if action == "enrich_indicator":
        value = str(params.get("value", ""))
        row = db.one("SELECT * FROM indicators WHERE tenant_id=? AND value=?", (tenant_id, value))
        if not row:
            return {"found": False, "value": value}
        return {"found": True, "value": value, "confidence": row["confidence"], "source": row["source"],
                "tags": unj(row["tags_json"], [])}
    if action == "lookup_asset":
        host = str(params.get("host", ""))
        asset = db.one("SELECT * FROM assets WHERE tenant_id=? AND (hostname=? OR ip=?)", (tenant_id, host, host))
        if not asset:
            return {"found": False, "host": host}
        agent = db.one("SELECT id, status, last_seen FROM agents WHERE tenant_id=? AND hostname=?", (tenant_id, host))
        return {"found": True, "asset": {k: asset[k] for k in ("hostname", "ip", "os", "criticality", "site")},
                "tags": unj(asset["tags_json"], []), "agent": agent}
    if action == "lookup_identity":
        username = str(params.get("username", ""))
        ident = db.one("SELECT * FROM identities WHERE tenant_id=? AND username=?", (tenant_id, username))
        return {"found": bool(ident), "identity": ident}
    if action == "block_indicator":
        value = str(params.get("value", "")).strip()[:512]
        ioc_type = str(params.get("type", "ip")).strip().lower()
        if not value or ioc_type not in ("ip", "domain", "url", "sha256", "md5", "email", "filename"):
            raise PlaybookError("block_indicator needs a valid type and value")
        existing = db.one("SELECT id FROM indicators WHERE tenant_id=? AND ioc_type=? AND value=?",
                          (tenant_id, ioc_type, value))
        if existing:
            return {"blocked": True, "id": existing["id"], "already_present": True}
        new_id = str(uuid.uuid4())
        db.execute(
            "INSERT INTO indicators (id, tenant_id, ioc_type, value, confidence, source, tags_json, expires_at, created_at)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            (new_id, tenant_id, ioc_type, value, 1.0, "soar-block", j(["blocked"]), None, utcnow()),
        )
        return {"blocked": True, "id": new_id, "value": value}
    if action == "isolate_host":
        host = str(params.get("host", ""))
        asset = db.one("SELECT * FROM assets WHERE tenant_id=? AND hostname=?", (tenant_id, host))
        if not asset:
            return {"isolated": False, "reason": "unknown asset"}
        tags = unj(asset["tags_json"], [])
        if "isolated" not in tags:
            tags.append("isolated")
        db.execute("UPDATE assets SET tags_json=?, updated_at=? WHERE id=?", (j(tags), utcnow(), asset["id"]))
        return {"isolated": True, "host": host}
    if action == "disable_user":
        username = str(params.get("username", ""))
        ident = db.one("SELECT * FROM identities WHERE tenant_id=? AND username=?", (tenant_id, username))
        if not ident:
            return {"disabled": False, "reason": "unknown identity"}
        db.execute("UPDATE identities SET status='disabled', updated_at=? WHERE id=?", (utcnow(), ident["id"]))
        return {"disabled": True, "username": username}
    if action == "quarantine_file":
        return {"queued": False, "status": "request_only", "host": params.get("host"), "path": params.get("path"),
                "note": "No endpoint executor. Verify quarantine independently."}
    if action == "collect_artifact":
        return {"queued": False, "status": "request_only", "host": params.get("host"), "artifact": params.get("artifact"),
                "chain_of_custody": None, "note": "No artifact was retrieved."}
    if action == "create_case":
        with db.tx() as conn:
            return create_case_in_transaction(conn, tenant_id, params, ctx)
    if action == "notify":
        return {"notified": False, "status": "request_only", "channel": params.get("channel"), "message": params.get("message")}
    if action == "generate_report":
        report = reports_mod.generate(tenant_id, str(params.get("kind", "posture")),
                                      actor=str(ctx.get("actor") or "soar"), fmt="markdown")
        return {"report_id": report["id"], "path": report["path"]}
    if action == "request_approval":
        return {"approval_requested": True, "reason": params.get("reason", "")}
    raise PlaybookError(f"unknown action '{action}'")


def run_playbook(tenant_id: str, playbook_key: str, *, actor: str, dry_run: bool = True,
                 alert_id: str | None = None, params: dict[str, Any] | None = None) -> dict[str, Any]:
    db = get_db()
    row = db.one("SELECT * FROM playbooks WHERE tenant_id=? AND playbook_key=? AND status='active'",
                 (tenant_id, playbook_key))
    if not row:
        raise PlaybookError(f"playbook '{playbook_key}' not found")
    pb = parse_playbook(row["yaml"])
    run_id = str(uuid.uuid4())
    started = utcnow()
    ctx: dict[str, Any] = {
        "actor": actor,
        "alert_id": alert_id or "",
        "params": params or {},
        "playbook": {"key": pb["key"], "version": pb.get("version", 1)},
    }
    if alert_id:
        alert = db.one("SELECT * FROM alerts WHERE tenant_id=? AND id=?", (tenant_id, alert_id))
        if not alert:
            raise PlaybookError("alert not found")
        ctx["alert"] = {
            "id": alert["id"], "title": alert["title"], "severity": alert["severity"],
            "risk": alert["risk_score"], "rule": alert["rule_key"],
            "entity": unj(alert["entity_json"], {}),
        }
        ctx["entity"] = unj(alert["entity_json"], {})
        ctx["host"] = ctx["entity"].get("host", "")
        ctx["user"] = ctx["entity"].get("user", "")
    missing = [field for field in pb.get("requires_entity", []) if not ctx.get("entity", {}).get(field)]
    warning = "Missing alert entity fields: " + ", ".join(missing)
    if missing and not dry_run:
        raise PlaybookError(warning)
    steps_ctx = list(pb.get("steps", []))
    results: list[dict[str, Any]] = []
    status = "completed"
    pending_index = -1
    for idx, step in enumerate(steps_ctx):
        action = step["action"]
        step_params = _step_params(step, ctx)
        meta = ACTIONS[action]
        preview = _step_preview(tenant_id, step, step_params)
        _fence(tenant_id,alert_id,step_params,preview)
        context_update = {"alert": ctx.get("alert"), "entity": ctx.get("entity"), "host": ctx.get("host"),
                          "user": ctx.get("user"), "params": ctx.get("params"), "actor": actor}
        entry = {
            "index": idx, "id": step["id"], "action": action, "impact": meta["impact"],
            "params": step_params, "preview": preview, "status": "planned" if dry_run else "pending",
        }
        if missing:
            preview["warnings"].append(warning)
        needs_approval = preview["requires_approval"]
        if dry_run:
            entry["would_execute"] = not missing
            entry["requires_approval"] = needs_approval
            results.append(entry)
            continue
        if needs_approval and not ctx.get("approved"):
            entry["playbook_sha256"] = hashlib.sha256(row["yaml"].encode()).hexdigest()
            entry["status"] = "awaiting_approval"
            entry["requires_approval"] = True
            results.append(entry)
            status = "awaiting_approval"
            pending_index = idx
            break
        try:
            output = _apply_action(tenant_id, action, step_params, ctx)
            entry["status"] = "completed"
            entry["output"] = output
            if action == "create_case":
                ctx["incident_id"] = output.get("incident_id")
            if action == "generate_report":
                ctx["report_path"] = output.get("path")
        except Exception as exc:  # keep the run record, mark it failed
            entry["status"] = "failed"
            entry["error"] = str(exc)[:400]
            status = "failed"
            results.append(entry)
            break
        results.append(entry)

    if dry_run:
        status = "dry_run"
    db.execute(
        "INSERT INTO runs (id, tenant_id, playbook_key, status, dry_run, trigger, alert_id, requested_by,"
        " params_json, steps_json, started_at, ended_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (run_id, tenant_id, playbook_key, status, 1 if dry_run else 0, str(pb.get("trigger", "manual")),
         alert_id, actor, j(params or {}), j(results), started,
         None if status == "awaiting_approval" else utcnow()),
    )
    audit(tenant_id, actor, "soar.run", target=run_id, detail={
        "playbook": playbook_key, "dry_run": dry_run, "status": status, "alert": alert_id})
    return {
        "run_id": run_id, "status": status, "dry_run": dry_run,
        "steps": results, "pending_index": pending_index,
        "requires_approval": status == "awaiting_approval",
        "context": context_update,
    }


def approve_run(tenant_id: str, run_id: str, *, approver: str, approver_id: str, approved: bool = True) -> dict[str, Any]:
    db = get_db()
    run = db.one("SELECT * FROM runs WHERE tenant_id=? AND id=?", (tenant_id, run_id))
    if not run:
        raise PlaybookError("run not found")
    if run["status"] != "awaiting_approval":
        raise PlaybookError(f"run is '{run['status']}', not awaiting approval")
    if run["requested_by"] in (approver_id, approver):
        raise PlaybookError("the requester cannot approve their own high-impact action")
    steps = unj(run["steps_json"], [])
    if not isinstance(steps, list):
        raise PlaybookError("run steps are unreadable")
    saved_params = unj(run.get("params_json"), {})
    if not isinstance(saved_params, dict):
        saved_params = {}
    pb = db.one("SELECT * FROM playbooks WHERE tenant_id=? AND playbook_key=?",
                (tenant_id, run["playbook_key"]))
    try:
        parsed = parse_playbook(pb["yaml"]) if pb else {
            "key": run["playbook_key"], "version": 1, "steps": []}
    except PlaybookError:
        parsed = {"key": run["playbook_key"], "version": 1, "steps": []}
    ctx = {"actor": approver, "alert_id": run["alert_id"] or "", "approved": approved,
           "playbook": {"key": run["playbook_key"], "version": int(parsed.get("version", 1))},
           "params": saved_params}
    if run["alert_id"]:
        alert = db.one("SELECT * FROM alerts WHERE tenant_id=? AND id=?", (tenant_id, run["alert_id"]))
        if alert:
            entity = unj(alert["entity_json"], {})
            ctx.update({"alert": {"id": alert["id"], "title": alert["title"], "severity": alert["severity"]},
                        "entity": entity, "host": entity.get("host", ""), "user": entity.get("user", "")})
    if not approved:
        if not db.execute("UPDATE runs SET status='rejected', ended_at=?, approved_by=? WHERE id=? "
                          "AND status='awaiting_approval' AND steps_json=?",
                          (utcnow(), approver_id, run_id, run["steps_json"])).rowcount:
            raise PlaybookError("approval already handled")
        audit(tenant_id, approver, "soar.reject", target=run_id, detail={"run": run_id})
        return {"run_id": run_id, "status": "rejected", "steps": steps}

    pending = None
    pending_index = -1
    for step in steps:
        if step.get("status") == "awaiting_approval":
            pending = step
            pending_index = int(step.get("index", -1))
            break
    if pending is None:
        raise PlaybookError("no pending step")
    # The current playbook must still match the steps that led to this approval.
    # Otherwise the approver would approve different steps than were previewed.
    current_steps = parsed.get("steps", [])
    for idx in range(pending_index + 1):
        if idx >= len(current_steps) or idx >= len(steps):
            raise PlaybookError("playbook changed since this run started; start a new run")
        if (current_steps[idx].get("id") != steps[idx].get("id")
                or current_steps[idx].get("action") != steps[idx].get("action")):
            raise PlaybookError("playbook changed since this run started; start a new run")
    if not pb or pb["status"] != "active" or pending.get("playbook_sha256") != hashlib.sha256(pb["yaml"].encode()).hexdigest():
        raise PlaybookError("playbook changed since this run started; start a new run")
    with db.tx() as conn:
        changed = conn.execute("UPDATE runs SET status='executing' WHERE tenant_id=? AND id=? "
                               "AND status='awaiting_approval' AND steps_json=? "
                               "AND EXISTS(SELECT 1 FROM playbooks WHERE id=? AND yaml=? AND status='active')",
                               (tenant_id, run_id, run["steps_json"], pb["id"], pb["yaml"]))
        if not changed.rowcount:
            raise PlaybookError("approval already handled or playbook changed")
        audit(tenant_id, approver, "soar.authorize", target=run_id, transaction=conn,
              detail={"step": pending_index, "playbook_sha256": pending["playbook_sha256"]})
    try:
        output = _apply_action(tenant_id, pending["action"], pending.get("params", {}), ctx)
        pending["status"] = "completed"
        pending["output"] = output
        pending["approved_by"] = approver
        if pending["action"] == "create_case":
            ctx["incident_id"] = output.get("incident_id")
        if pending["action"] == "generate_report":
            ctx["report_path"] = output.get("path")
    except Exception as exc:
        pending["status"] = "failed"
        pending["error"] = str(exc)[:400]
        db.execute("UPDATE runs SET status='failed', ended_at=?, approved_by=?, steps_json=? WHERE id=?",
                   (utcnow(), approver_id, j(steps), run_id))
        audit(tenant_id, approver, "soar.approve", target=run_id, outcome="error",
              detail={"run": run_id, "status": "failed"})
        return {"run_id": run_id, "status": "failed", "steps": steps}

    # Continue the remaining steps after the approved one.
    start = pending_index + 1
    for offset, step in enumerate(current_steps[start:], start=start):
        params = _step_params(step, ctx)
        meta = ACTIONS[step["action"]]
        entry = {"index": offset, "id": step["id"], "action": step["action"],
                 "impact": meta["impact"], "params": params, "status": "pending"}
        preview = _step_preview(tenant_id, step, params)
        _fence(tenant_id,run.get("alert_id"),params,preview)
        entry["preview"] = preview
        if preview["requires_approval"]:
            entry["requires_approval"] = True
            entry["playbook_sha256"] = pending["playbook_sha256"]
            entry["status"] = "awaiting_approval"
            steps.append(entry)
            db.execute("UPDATE runs SET status='awaiting_approval', approved_by=?, steps_json=? WHERE id=?",
                       (approver_id, j(steps), run_id))
            return {"run_id": run_id, "status": "awaiting_approval", "steps": steps}
        try:
            entry["output"] = _apply_action(tenant_id, step["action"], params, ctx)
            entry["status"] = "completed"
            if step["action"] == "create_case":
                ctx["incident_id"] = entry["output"].get("incident_id")
            if step["action"] == "generate_report":
                ctx["report_path"] = entry["output"].get("path")
        except Exception as exc:
            entry["status"] = "failed"
            entry["error"] = str(exc)[:400]
            steps.append(entry)
            db.execute("UPDATE runs SET status='failed', ended_at=?, approved_by=?, steps_json=? WHERE id=?",
                       (utcnow(), approver_id, j(steps), run_id))
            audit(tenant_id, approver, "soar.approve", target=run_id, outcome="error",
                  detail={"run": run_id, "status": "failed"})
            return {"run_id": run_id, "status": "failed", "steps": steps}
        steps.append(entry)

    db.execute("UPDATE runs SET status='completed', ended_at=?, approved_by=?, steps_json=? WHERE id=?",
               (utcnow(), approver_id, j(steps), run_id))
    audit(tenant_id, approver, "soar.approve", target=run_id, detail={"run": run_id, "status": "completed"})
    return {"run_id": run_id, "status": "completed", "steps": steps}
