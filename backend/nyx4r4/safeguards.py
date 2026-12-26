"""Local automatic-response limits. One SQLite transaction owns admission and mutation."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, HTTPException, Request

from .auth import require
from .db import get_db, j, unj
from .security import audit, utcnow

router = APIRouter()
DEFAULTS = {"global_limit": 30, "rule_limit": 6, "paused": False, "epoch": 0}


def read(conn, tenant, key, default=None):
    row = conn.execute(
        "SELECT value_json FROM settings WHERE tenant_id=? AND key=?", (tenant, key)
    ).fetchone()
    return unj(row[0], default) if row else default


def write(conn, tenant, key, value):
    conn.execute(
        "INSERT OR REPLACE INTO settings(tenant_id,key,value_json,updated_at) VALUES(?,?,?,?)",
        (tenant, key, j(value), utcnow()),
    )


def lock(conn):
    if not conn.in_transaction:
        conn.execute("BEGIN IMMEDIATE")


def reserve(conn, tenant, rule, action, target, prior=None):
    """Caller must hold a write transaction. Only charge real changes."""
    lock(conn)
    limits = read(conn, "", "response:limits", DEFAULTS)
    key = "response:rule:" + rule
    local = read(conn, tenant, key, {})
    if limits["paused"] or local.get("paused"):
        return False
    for global_scope, config, threshold in (
        (True, limits, limits["global_limit"]),
        (False, local, local.get("limit", limits["rule_limit"])),
    ):
        sql = "SELECT count(*) FROM automatic_changes WHERE seq>? AND ts>strftime('%Y-%m-%dT%H:%M:%SZ','now','-60 seconds')"
        args = [config.get("epoch", 0)]
        if not global_scope:
            sql += " AND tenant_id=? AND rule_key=?"
            args.extend([tenant, rule])
        if conn.execute(sql, args).fetchone()[0] >= threshold:
            config["paused"] = True
            write(
                conn,
                "" if global_scope else tenant,
                "response:limits" if global_scope else key,
                config,
            )
            audit(
                tenant,
                "response-policy",
                "automation.tripped",
                target=rule,
                detail={"server": global_scope, "limit": threshold},
                transaction=conn,
            )
            return False
    conn.execute(
        "INSERT INTO automatic_changes(tenant_id,rule_key,action,target,ts,prior) VALUES(?,?,?,?,?,?)",
        (tenant, rule, action, target, utcnow(), j(prior)),
    )
    audit(
        tenant,
        "response-policy",
        "automation.admitted",
        target=target,
        detail={"rule": rule, "action": action},
        transaction=conn,
    )
    return True


def block(tenant, kind, typ, value):
    with get_db().tx() as conn:
        lock(conn)
        previous = conn.execute(
            "SELECT * FROM indicators WHERE tenant_id=? AND ioc_type=? AND value=?",
            (tenant, typ, value),
        ).fetchone()
        before = dict(previous) if previous else None
        tags = unj(before["tags_json"], []) if before else ["automatic", kind]
        if not isinstance(tags, list):
            return False
        if (
            before
            and "blocked" in tags
            and (not before["expires_at"] or before["expires_at"] > utcnow())
        ):
            return False
        if not reserve(conn, tenant, "defense:" + kind, "block_" + typ, value, before):
            return False
        seq = conn.execute("SELECT max(seq) FROM automatic_changes").fetchone()[0]
        if "blocked" not in tags:
            tags.append("blocked")
        if before:
            conn.execute(
                "UPDATE indicators SET tags_json=?,expires_at=NULL,confidence=MAX(confidence,0.9) WHERE id=?",
                (j(tags), before["id"]),
            )
        else:
            conn.execute(
                "INSERT INTO indicators(id,tenant_id,ioc_type,value,confidence,source,tags_json,created_at) VALUES(?,?,?,?,?,?,?,?)",
                (
                    str(uuid.uuid4()),
                    tenant,
                    typ,
                    value,
                    0.95 if typ == "ip" else 0.9,
                    "auto-block:" + kind,
                    j(tags),
                    utcnow(),
                ),
            )
        current = conn.execute(
            "SELECT * FROM indicators WHERE tenant_id=? AND ioc_type=? AND value=?",
            (tenant, typ, value),
        ).fetchone()
        conn.execute(
            "UPDATE automatic_changes SET applied=? WHERE seq=?",
            (j(dict(current)), seq),
        )
        return True


@router.get("/response-safety")
def status(request: Request):
    user = require("read")(request)
    tenant = user["tenant_id"]
    db = get_db()
    with db.tx() as conn:
        limits = read(conn, "", "response:limits", DEFAULTS)
        rules = [
            {"rule": r[0][14:], **unj(r[1], {})}
            for r in conn.execute(
                "SELECT key,value_json FROM settings WHERE tenant_id=? AND key LIKE 'response:rule:%' ORDER BY key",
                (tenant,),
            )
        ]
        tier = read(conn, tenant, "workspace:" + user["id"], "advanced")
    changes = (
        db.query(
            "SELECT seq,action,target,ts,rule_key FROM automatic_changes WHERE tenant_id=? AND applied IS NOT NULL AND undone IS NULL ORDER BY seq DESC LIMIT 100",
            (tenant,),
        )
        if user["role"] == "super_admin"
        else []
    )
    return {**limits, "rules": rules, "blocks": changes, "tier": tier}


@router.post("/response-safety")
def control(payload: dict, request: Request):
    user = require("read")(request)
    tenant, actor = user["tenant_id"], user["email"]
    op = payload.get("operation")
    with get_db().tx() as conn:
        lock(conn)
        if op == "tier":
            if payload.get("tier") not in ("basic", "advanced"):
                raise HTTPException(422, "Choose Basic or Advanced")
            write(conn, tenant, "workspace:" + user["id"], payload["tier"])
            return {"ok": True}
        if user["role"] != "super_admin":
            raise HTTPException(403, "Server administrator required")
        rule = payload.get("rule", "")
        if not isinstance(rule, str) or len(rule) > 150 or rule != rule.strip():
            raise HTTPException(422, "Invalid rule")
        scope, key = (
            (tenant, "response:rule:" + rule) if rule else ("", "response:limits")
        )
        config = read(conn, scope, key, {} if rule else dict(DEFAULTS))
        if op == "undo":
            row = conn.execute(
                "SELECT * FROM automatic_changes WHERE tenant_id=? AND seq=? AND undone IS NULL AND applied IS NOT NULL",
                (tenant, str(payload.get("seq", ""))[:24]),
            ).fetchone()
            if not row:
                raise HTTPException(404, "No reversible block")
            after = unj(row["applied"], {})
            current = conn.execute(
                "SELECT * FROM indicators WHERE tenant_id=? AND id=?",
                (tenant, after["id"]),
            ).fetchone()
            if not current or dict(current) != after:
                raise HTTPException(409, "Indicator has changed. Review it manually.")
            before = unj(row["prior"], None)
            if before:
                conn.execute(
                    "UPDATE indicators SET tags_json=?,confidence=?,expires_at=? WHERE tenant_id=? AND id=?",
                    (
                        before["tags_json"],
                        before["confidence"],
                        before["expires_at"],
                        tenant,
                        after["id"],
                    ),
                )
            else:
                conn.execute(
                    "DELETE FROM indicators WHERE tenant_id=? AND id=?",
                    (tenant, after["id"]),
                )
            conn.execute(
                "UPDATE automatic_changes SET undone=? WHERE seq=?",
                (utcnow(), row["seq"]),
            )
            rule = str(row["seq"])
        elif op in ("pause", "clear", "configure"):
            if op == "configure":
                for field in ("limit",) if rule else ("global_limit", "rule_limit"):
                    value = payload.get(field)
                    if type(value) is not int or not 1 <= value <= 10000:
                        raise HTTPException(
                            422, "Limits must be integers from 1 to 10000"
                        )
                    config[field] = value
            else:
                config["paused"] = op == "pause"
                if op == "clear":
                    config["epoch"] = conn.execute(
                        "SELECT coalesce(max(seq),0) FROM automatic_changes"
                    ).fetchone()[0]
            write(conn, scope, key, config)
        else:
            raise HTTPException(422, "Unknown operation")
        audit(
            tenant,
            actor,
            "automation." + op,
            target=rule or "server",
            detail=config,
            transaction=conn,
        )
    return {"ok": True}
