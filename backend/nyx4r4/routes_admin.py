"""Users, audit, API keys, settings, notifications, tenants, and system status."""
from __future__ import annotations

import os
import platform
import shutil
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, HTTPException, Request

from . import __version__
from .auth import require
from .config import settings, validate_tenant_setting
from .db import get_db, j, unj
from .models import Role
from .pipeline import metrics, stats
from .security import audit, hash_password, new_token, password_problems, token_hash, utcnow, verify_audit_chain

router = APIRouter(prefix="/api", tags=["admin"])


@router.get("/users")
def list_users(request: Request) -> dict:
    user = require("admin")(request)
    rows = get_db().query(
        "SELECT id, email, username, role, status, mfa_enabled, must_change_password, created_at, last_login"
        " FROM users WHERE tenant_id=? ORDER BY created_at", (user["tenant_id"],))
    return {"users": rows}


@router.post("/users")
def create_user(payload: dict, request: Request) -> dict:
    user = require("manage_users")(request)
    email = str(payload.get("email", "")).strip()
    username = str(payload.get("username", "")).strip()
    role = str(payload.get("role", "analyst"))
    if not email or "@" not in email or not username:
        raise HTTPException(status_code=422, detail="valid email and username are required")
    if role not in {r.value for r in Role}:
        raise HTTPException(status_code=422, detail="invalid role")
    if role == Role.SUPER_ADMIN.value and user["role"] != Role.SUPER_ADMIN.value:
        raise HTTPException(status_code=403, detail="only a super admin can create a super admin")
    db = get_db()
    if db.one("SELECT id FROM users WHERE tenant_id=? AND lower(email)=lower(?)", (user["tenant_id"], email)):
        raise HTTPException(status_code=409, detail="email already exists")
    temp_password = new_token(16)
    user_id = str(uuid.uuid4())
    db.execute(
        "INSERT INTO users (id, tenant_id, email, username, password_hash, role, status, recovery_codes_json,"
        " must_change_password, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (user_id, user["tenant_id"], email, username[:80], hash_password(temp_password), role, "active", "[]",
         1, utcnow(), utcnow()))
    audit(user["tenant_id"], user["email"], "user.create", target=user_id, detail={"role": role})
    return {"id": user_id, "temporary_password": temp_password,
            "note": "Give the password to the user out of band; they must change it at first login."}


@router.patch("/users/{user_id}")
def update_user(user_id: str, payload: dict, request: Request) -> dict:
    user = require("manage_users")(request)
    with get_db().tx() as conn:
        conn.execute("BEGIN IMMEDIATE")
        target = conn.execute("SELECT * FROM users WHERE tenant_id=? AND id=?", (user["tenant_id"], user_id)).fetchone()
        if not target:
            raise HTTPException(status_code=404, detail="user not found")
        actor_is_super = user["role"] == Role.SUPER_ADMIN.value
        if target["role"] == Role.SUPER_ADMIN.value and not actor_is_super:
            raise HTTPException(status_code=403, detail="only a super admin can change a super admin")
        if target["id"] == user["id"] and payload.get("status") == "disabled":
            raise HTTPException(status_code=422, detail="you cannot disable your own account")
        if payload.get("role") is not None and payload.get("role") != "":
            role_value = payload["role"]
            if not isinstance(role_value, str) or role_value not in {r.value for r in Role}:
                raise HTTPException(status_code=422, detail="invalid role")
            if role_value == Role.SUPER_ADMIN.value and not actor_is_super:
                raise HTTPException(status_code=403, detail="only a super admin can grant super admin")
            if target["id"] == user["id"] and role_value != target["role"]:
                raise HTTPException(status_code=422, detail="you cannot change your own role")
            conn.execute("UPDATE users SET role=?, updated_at=? WHERE id=?", (role_value, utcnow(), user_id))
        if "status" in payload and payload["status"] not in ("active", "disabled"):
            raise HTTPException(422, "invalid status")
        if payload.get("status") in ("active", "disabled"):
            conn.execute("UPDATE users SET status=?, updated_at=? WHERE id=?", (payload["status"], utcnow(), user_id))
            if payload["status"] == "disabled":
                conn.execute("UPDATE sessions SET revoked=1 WHERE user_id=?", (user_id,))
        audit(user["tenant_id"], user["email"], "user.update", target=user_id, detail={k: payload[k] for k in ("role", "status") if payload.get(k)}, transaction=conn)
        return {"ok": True}


@router.post("/users/{user_id}/reset")
def reset_user_password(user_id: str, request: Request) -> dict:
    user = require("manage_users")(request)
    db = get_db()
    target = db.one("SELECT * FROM users WHERE tenant_id=? AND id=?", (user["tenant_id"], user_id))
    if not target:
        raise HTTPException(status_code=404, detail="user not found")
    if target["role"] == Role.SUPER_ADMIN.value and user["role"] != Role.SUPER_ADMIN.value:
        raise HTTPException(status_code=403, detail="only a super admin can reset a super admin")
    temp = new_token(16)
    db.execute("UPDATE users SET password_hash=?, must_change_password=1, updated_at=? WHERE id=?",
               (hash_password(temp), utcnow(), user_id))
    db.execute("UPDATE sessions SET revoked=1 WHERE user_id=?", (user_id,))
    audit(user["tenant_id"], user["email"], "user.password_reset", target=user_id, detail={"forced": True})
    return {"temporary_password": temp}


@router.get("/audit")
def audit_log(request: Request, limit: int = 200, action: str | None = None) -> dict:
    user = require("audit")(request)
    sql = "SELECT * FROM audit_events WHERE tenant_id=?"
    params: list[Any] = [user["tenant_id"]]
    if action:
        sql += " AND action LIKE ?"
        params.append(f"{action}%")
    rows = get_db().query(sql + " ORDER BY id DESC LIMIT ?", params + [max(1, min(limit, 1000))])
    major_prefixes = ("settings.", "tenant.", "user.", "apikey.", "auth.mfa", "auth.password",
                      "auth.recovery", "mode.change", "backup.create", "content.reload", "rule.publish",
                      "playbook.import", "agent.enroll", "agent.revoke", "network.", "dlp.policy",
                      "ti.config", "onboarding.posture", "alert.take_action", "ai.call.flagged")
    for row in rows:
        row["detail"] = unj(row["detail_json"], {})
        row["major"] = any(str(row.get("action") or "").startswith(p) for p in major_prefixes)
    return {"events": rows}


@router.get("/audit/verify")
def audit_verify(request: Request) -> dict:
    user = require("audit")(request)
    ok, length, message = verify_audit_chain(user["tenant_id"])
    return {"valid": ok, "records": length, "message": message}


@router.get("/api-keys")
def list_keys(request: Request) -> dict:
    user = require("admin")(request)
    rows = get_db().query(
        "SELECT id, name, scopes_json, created_at, last_used, revoked FROM api_keys WHERE tenant_id=?"
        " ORDER BY created_at DESC", (user["tenant_id"],))
    for row in rows:
        row["scopes"] = unj(row["scopes_json"], [])
    return {"keys": rows}


@router.post("/api-keys")
def create_key(payload: dict, request: Request) -> dict:
    user = require("admin")(request)
    name = str(payload.get("name", "")).strip()[:80]
    if not name:
        raise HTTPException(status_code=422, detail="name is required")
    scopes = payload.get("scopes", ["ingest"])
    if not isinstance(scopes, list) or not scopes or not all(isinstance(s, str) and s.strip() for s in scopes):
        raise HTTPException(status_code=422, detail="scopes must be a non-empty list of strings")
    scopes = [s.strip() for s in scopes]
    token = "nyx_" + new_token(30)
    key_id = str(uuid.uuid4())
    get_db().execute(
        "INSERT INTO api_keys (id, tenant_id, name, key_hash, scopes_json, created_by, created_at)"
        " VALUES (?,?,?,?,?,?,?)",
        (key_id, user["tenant_id"], name, token_hash(token), j(scopes), user["email"], utcnow()))
    audit(user["tenant_id"], user["email"], "apikey.create", target=key_id, detail={"name": name})
    return {"id": key_id, "key": token, "note": "Shown once. Store it in the sending system's secret store."}


@router.delete("/api-keys/{key_id}")
def revoke_key(key_id: str, request: Request) -> dict:
    user = require("admin")(request)
    get_db().execute("UPDATE api_keys SET revoked=1 WHERE tenant_id=? AND id=?", (user["tenant_id"], key_id))
    audit(user["tenant_id"], user["email"], "apikey.revoke", target=key_id)
    return {"ok": True}


def _visible_settings(user, values):
    if user["role"] == Role.SUPER_ADMIN.value:
        return values
    return {k: v for k, v in values.items() if k != "cold_backup_dir"}


@router.get("/settings")
def get_settings(request: Request) -> dict:
    user = require("admin")(request)
    tenant = get_db().one("SELECT * FROM tenants WHERE id=?", (user["tenant_id"],))
    tenant_settings = unj(tenant["settings_json"], {}) if tenant else {}
    return {
        "tenant": {k: tenant[k] for k in ("id", "name", "slug", "status", "created_at")} if tenant else None,
        "settings": _visible_settings(user, tenant_settings),
        "runtime": {
            "profile": settings.profile, "port": settings.port, "tls": bool(settings.tls_cert),
            "data_dir": str(settings.data_dir) if user["role"] == "super_admin" else None, "demo_mode": settings.demo_mode,
            "red_capability_pack": settings.red_enabled,
            "retention_days": tenant_settings.get("retention_days", settings.retention_days),
            "llm": {"endpoint": settings.ollama_url, "model": settings.llm_model or "not configured"},
        },
    }


@router.patch("/settings")
def update_settings(payload: dict, request: Request) -> dict:
    user = require("admin")(request)
    with get_db().tx() as conn:
        conn.execute("BEGIN IMMEDIATE")
        tenant = conn.execute("SELECT * FROM tenants WHERE id=?", (user["tenant_id"],)).fetchone()
        if not tenant:
            raise HTTPException(status_code=400, detail="tenant missing")
        tenant_settings = unj(tenant["settings_json"], {})
        if not isinstance(tenant_settings, dict):
            tenant_settings = {}
        if "cold_backup_dir" in payload and user["role"] != Role.SUPER_ADMIN.value:
            raise HTTPException(403, "Only a super administrator can select a server path")
        changed = []
        for key in ("retention_days", "notifications", "organization", "site", "onboarding", "ueba_enabled",
                    "llm_model", "backup_schedule", "cold_backup_dir", "ai_proactive_hunting"):
            if key in payload:
                try:
                    tenant_settings[key] = validate_tenant_setting(key, payload[key])
                    changed.append(key)
                except ValueError as exc:
                    raise HTTPException(status_code=422, detail=str(exc))
        if "retention_days" in tenant_settings:
            try:
                tenant_settings["retention_days"] = max(1, min(3650, int(tenant_settings["retention_days"])))
            except (TypeError, ValueError):
                raise HTTPException(status_code=422, detail="retention_days must be a number between 1 and 3650")
        conn.execute("UPDATE tenants SET settings_json=? WHERE id=?", (j(tenant_settings), tenant["id"]))
        audit(user["tenant_id"], user["email"], "settings.update", detail={"settings_keys": changed}, transaction=conn)
        return {"ok": True, "settings": _visible_settings(user, tenant_settings)}


@router.get("/notifications")
def notifications(request: Request, limit: int = 50) -> dict:
    user = require("read")(request)
    rows = get_db().query(
        "SELECT * FROM notification_channels WHERE tenant_id=? ORDER BY created_at DESC LIMIT ?",
        (user["tenant_id"], max(1, min(limit, 200))))
    for row in rows:
        row["payload"] = unj(row["config_json"], {})
    return {"notifications": rows,
            "delivery": "In-app queue only. Email/webhook channels need a configured connector."}


@router.post("/notifications/{notification_id}/read")
def mark_read(notification_id: str, request: Request) -> dict:
    user = require("read")(request)
    db = get_db()
    row = db.one("SELECT * FROM notification_channels WHERE tenant_id=? AND id=?",
                 (user["tenant_id"], notification_id))
    if not row:
        raise HTTPException(status_code=404, detail="notification not found")
    payload = unj(row["config_json"], {})
    payload["read"] = True
    db.execute("UPDATE notification_channels SET config_json=?, status='read' WHERE id=?",
               (j(payload), notification_id))
    return {"ok": True}


@router.get("/system")
def system_status(request: Request) -> dict:
    user = require("read")(request)
    disk = shutil.disk_usage(settings.data_dir)
    db_size = settings.db_path.stat().st_size if settings.db_path.exists() else 0
    return {
        "version": __version__,
        "profile": settings.profile,
        "os": platform.platform(),
        "python": platform.python_version(),
        "cpu_count": os.cpu_count(),
        "disk": {"total": disk.total, "used": disk.used, "free": disk.free,
                 "percent": round(100 * disk.used / disk.total, 1)},
        "database_bytes": db_size,
        "metrics": metrics.snapshot(),
        "plugins": len(get_db().query("SELECT id FROM rules WHERE tenant_id=?", (user["tenant_id"],))),
        "updates": _update_status(),
    }


def _update_status() -> dict[str, Any]:
    path = settings.data_dir / "update-channel.json"
    if not path.exists():
        return {"channel": "none", "status": "unconfigured",
                "note": "Signed update channel is not configured. Updates are applied manually from "
                        "a verified offline bundle; see docs/administration.md."}
    try:
        import json
        data = json.loads(path.read_text())
        return {"status": "available" if data.get("version") != __version__ else "current", **data}
    except (ValueError, OSError):
        return {"status": "error", "note": "Update channel file is unreadable."}


@router.get("/tenants")
def list_tenants(request: Request) -> dict:
    user = require("read")(request)
    if Role(user["role"]) != Role.SUPER_ADMIN:
        tenant = get_db().one("SELECT id, name, slug, status, created_at FROM tenants WHERE id=?",
                              (user["tenant_id"],))
        return {"tenants": [tenant] if tenant else []}
    rows = get_db().query("SELECT id, name, slug, status, created_at FROM tenants ORDER BY created_at")
    audit(user["tenant_id"], user["email"], "tenant.directory", detail={"count": len(rows)})
    return {"tenants": rows}


@router.post("/tenants")
def create_tenant(payload: dict, request: Request) -> dict:
    user = require("manage_tenants")(request)
    name = str(payload.get("name", "")).strip()
    slug = str(payload.get("slug", "")).strip().lower()
    if not name or not slug.isalnum():
        raise HTTPException(status_code=422, detail="name and alphanumeric slug are required")
    db = get_db()
    if db.one("SELECT id FROM tenants WHERE slug=?", (slug,)):
        raise HTTPException(status_code=409, detail="slug already exists")
    tenant_id = str(uuid.uuid4())
    db.execute("INSERT INTO tenants (id, name, slug, status, settings_json, created_at, created_by)"
               " VALUES (?,?,?,?,?,?,?)",
               (tenant_id, name, slug, "active", j({"setup_complete": False}), utcnow(), user["email"]))
    db.execute("INSERT INTO mode_state (tenant_id, mode, changed_at, changed_by) VALUES (?,?,?,?)",
               (tenant_id, "blue", utcnow(), user["email"]))
    from .seed import load_content
    load_content(tenant_id)
    audit(user["tenant_id"], user["email"], "tenant.create", target=tenant_id, detail={"slug": slug})
    return {"id": tenant_id, "slug": slug}


@router.get("/capacity")
def capacity(request: Request) -> dict:
    user = require("read")(request)
    db = get_db()
    count = db.one("SELECT COUNT(*) c FROM events WHERE tenant_id=?", (user["tenant_id"],))["c"]
    fields = {"status": "ok", "events": count,
              "disk_percent": (lambda d: round(100 * d.used / d.total, 1))(shutil.disk_usage(settings.data_dir)),
              "metrics": metrics.snapshot()}
    if fields["disk_percent"] > 85:
        fields["status"] = "warning"
        fields["warning"] = "Disk is above 85% used; retention or capacity action is needed."
    return fields
