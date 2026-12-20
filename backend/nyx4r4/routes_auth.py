"""Authentication, first-run setup, MFA, and session endpoints."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request, Response

from .auth import (SESSION_COOKIE, create_session, issue_session, new_challenge, peek_challenge,
                   active_tenant, require, revoke_session, resolve_session)
from .config import settings
from .db import get_db, j, unj
from .models import LoginRequest, MFALoginRequest, SetupRequest
from .security import (audit, hash_password, hash_recovery_codes, login_limiter, new_recovery_codes,
                       new_totp_secret, password_problems, token_hash, totp_uri, totp_verify,
                       use_recovery_code, utcnow, verify_password)

router = APIRouter(prefix="/api", tags=["auth"])


def _cookie(response: Response, token: str) -> None:
    response.set_cookie(
        SESSION_COOKIE, token, httponly=True, samesite="strict",
        secure=bool(settings.tls_cert), max_age=settings.session_hours * 3600, path="/",
    )


def _public_user(row: dict) -> dict:
    return {
        "id": row["id"], "email": row["email"], "username": row["username"],
        "role": row["role"], "tenant_id": row["tenant_id"], "mfa_enabled": bool(row["mfa_enabled"]),
        "must_change_password": bool(row["must_change_password"]), "require_mfa": settings.require_mfa,
    }


@router.get("/setup/state")
def setup_state(request: Request) -> dict:
    db = get_db()
    user = resolve_session(request)
    tenant = None
    if user:
        tenant_id = active_tenant(request, user)
        tenant = db.one("SELECT name,settings_json FROM tenants WHERE id=?", (tenant_id,))
    tenant_settings = unj(tenant["settings_json"], {}) if tenant else {}
    return {
        "product": "RAVXOR NYXARA",
        "training": bool(user) and settings.deployment == "training",
        "authenticated": bool(user),
        "setup_complete": bool(tenant_settings.get("setup_complete")),
        "organization": tenant["name"] if tenant else "",
        "initial_password_file": "initial-admin.txt",
        "has_admin": bool(db.one("SELECT 1 FROM users WHERE tenant_id=? AND role IN ('super_admin','security_admin') "
                                 "AND status='active' LIMIT 1", (tenant_id,))) if user else
                     bool(db.one("SELECT 1 FROM users WHERE role='super_admin' AND status='active' LIMIT 1")),
    }


@router.post("/auth/login")
def login(payload: LoginRequest, request: Request, response: Response) -> dict:
    ip = request.client.host if request.client else "unknown"
    if not login_limiter.check(f"login:{ip}"):
        audit("system", f"ip:{ip}", "auth.rate_limited", outcome="blocked")
        raise HTTPException(status_code=429, detail="too many attempts, try again later")
    row = None
    from .auth import authenticate
    row = authenticate(payload.email, payload.password)
    if not row:
        audit("system", "anonymous", "auth.login_failed", target=payload.email[:80], outcome="failure")
        raise HTTPException(status_code=401, detail="invalid email or password")
    if row["mfa_enabled"] and row["mfa_secret"]:
        challenge = new_challenge(row["id"])
        audit(row["tenant_id"], payload.email, "auth.mfa_challenge")
        return {"mfa_required": True, "challenge": challenge}
    if row["must_change_password"]:
        token, csrf = create_session(row, ip=ip, user_agent=request.headers.get("user-agent"))
        _cookie(response, token)
        audit(row["tenant_id"], row["email"], "auth.login", detail={"first_login": True})
        return {"mfa_required": False, "must_change_password": True, "csrf": csrf, "user": _public_user(row)}
    token, csrf = create_session(row, ip=ip, user_agent=request.headers.get("user-agent"))
    _cookie(response, token)
    audit(row["tenant_id"], row["email"], "auth.login")
    return {"mfa_required": False, "must_change_password": False, "csrf": csrf, "user": _public_user(row)}


@router.post("/auth/mfa")
def mfa_login(payload: MFALoginRequest, request: Request, response: Response) -> dict:
    return _complete_mfa(payload, request, response, recovery_only=False)


def _complete_mfa(payload: MFALoginRequest, request: Request, response: Response, *, recovery_only: bool) -> dict:
    ip = request.client.host if request.client else "unknown"
    if not login_limiter.check(f"login:{ip}"):
        raise HTTPException(status_code=429, detail="too many attempts, try again later")
    # Serialize verification, consumption and session creation, including other
    # processes sharing SQLite. A mistyped code leaves the challenge available.
    with get_db().tx() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = peek_challenge(payload.challenge)
        if not row or not row["mfa_enabled"]:
            raise HTTPException(status_code=401, detail="challenge expired")
        recovery = recovery_only or not totp_verify(row["mfa_secret"], payload.code)
        if recovery:
            ok, remaining = use_recovery_code(unj(row["recovery_codes_json"], []), payload.code)
            if not ok:
                audit(row["tenant_id"], row["email"], "auth.mfa_failed", outcome="failure")
                raise HTTPException(status_code=401, detail="invalid code")
            conn.execute("UPDATE users SET recovery_codes_json=? WHERE id=?", (j(remaining), row["id"]))
        changed = conn.execute("UPDATE login_challenges SET consumed=1 WHERE id=? AND consumed=0",
                               (token_hash(payload.challenge),))
        if changed.rowcount != 1:
            raise HTTPException(status_code=401, detail="challenge expired")
        token, csrf = issue_session(conn, row, ip=ip, user_agent=request.headers.get("user-agent"))
    _cookie(response, token)
    audit(row["tenant_id"], row["email"], "auth.login", detail={"mfa": True, "recovery_code": recovery})
    result = {"mfa_required": False, "must_change_password": bool(row["must_change_password"]),
              "csrf": csrf, "user": _public_user(row)}
    if recovery:
        result["remaining_codes"] = len(remaining)
    return result


@router.post("/auth/logout")
def logout(request: Request, response: Response) -> dict:
    token = request.cookies.get(SESSION_COOKIE)
    user = getattr(request.state, "user", None)
    if token:
        revoke_session(token)
    if user:
        audit(user["tenant_id"], user["email"], "auth.logout")
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"ok": True}


@router.get("/auth/me")
def me(request: Request) -> dict:
    user = require()(request)
    return {"user": _public_user(user), "csrf": user["csrf_token"]}


@router.post("/auth/password")
def change_password(payload: dict, request: Request) -> dict:
    user = require()(request)
    current = str(payload.get("current_password", ""))
    new = str(payload.get("new_password", ""))
    db = get_db()
    row = db.one("SELECT * FROM users WHERE id=?", (user["id"],))
    if not row or not verify_password(current, row["password_hash"]):
        raise HTTPException(status_code=400, detail="current password is wrong")
    problems = password_problems(new)
    if problems:
        raise HTTPException(status_code=400, detail="; ".join(problems))
    if current == new:
        raise HTTPException(status_code=400, detail="new password must differ")
    new_hash = hash_password(new)
    with db.tx() as conn:
        updated = conn.execute(
            "UPDATE users SET password_hash=?, must_change_password=0, pending_mfa_secret=NULL, updated_at=?"
            " WHERE id=? AND password_hash=? AND status='active'"
            " AND EXISTS (SELECT 1 FROM sessions WHERE id=? AND user_id=users.id AND revoked=0 AND expires_at>?)",
            (new_hash, utcnow(), user["id"], row["password_hash"], user["session_id"], utcnow()))
        if updated.rowcount != 1:
            raise HTTPException(status_code=409, detail="Account changed, sign in again")
        conn.execute("UPDATE sessions SET revoked=1 WHERE user_id=? AND id<>?", (user["id"], user["session_id"]))
    (settings.data_dir / "initial-admin.txt").unlink(missing_ok=True)
    audit(user["tenant_id"], user["email"], "auth.password_changed")
    return {"ok": True}


@router.post("/auth/mfa/enroll")
def mfa_enroll(request: Request) -> dict:
    user = require()(request)
    db = get_db()
    secret = new_totp_secret()
    if not db.execute("UPDATE users SET pending_mfa_secret=? WHERE id=? AND mfa_enabled=0",
                      (secret, user["id"])).rowcount:
        raise HTTPException(status_code=409, detail="disable the existing authenticator before replacing it")
    return {
        "secret": secret,
        "otpauth": totp_uri(secret, user["email"]),
        "current_code_hint": None,
        "note": "Add the secret to your authenticator, then confirm with /api/auth/mfa/confirm.",
    }


@router.post("/auth/mfa/confirm")
def mfa_confirm(payload: dict, request: Request) -> dict:
    user = require()(request)
    code = str(payload.get("code", ""))
    db = get_db()
    row = db.one("SELECT pending_mfa_secret FROM users WHERE id=?", (user["id"],))
    secret = row["pending_mfa_secret"] if row else None
    if not secret:
        raise HTTPException(status_code=400, detail="no pending MFA enrolment")
    if not totp_verify(secret, code):
        raise HTTPException(status_code=400, detail="invalid code")
    codes = new_recovery_codes()
    with db.tx() as conn:
        changed = conn.execute(
            "UPDATE users SET mfa_secret=?, mfa_enabled=1, pending_mfa_secret=NULL, recovery_codes_json=?, updated_at=?"
            " WHERE id=? AND pending_mfa_secret=? AND mfa_enabled=0",
            (secret, j(hash_recovery_codes(codes)), utcnow(), user["id"], secret))
        if changed.rowcount != 1:
            raise HTTPException(status_code=409, detail="enrolment changed, start again")
        conn.execute("UPDATE sessions SET revoked=1 WHERE user_id=? AND id<>?", (user["id"], user["session_id"]))
    audit(user["tenant_id"], user["email"], "auth.mfa_enabled")
    return {"ok": True, "recovery_codes": codes,
            "note": "Store these recovery codes offline now. They are shown only once."}


@router.post("/auth/mfa/disable")
def mfa_disable(payload: dict, request: Request) -> dict:
    user = require()(request)
    if settings.require_mfa:
        raise HTTPException(status_code=403, detail="MFA is required by server policy")
    code = str(payload.get("code", ""))
    db = get_db()
    row = db.one("SELECT * FROM users WHERE id=?", (user["id"],))
    if not row or not row["mfa_enabled"] or not totp_verify(row["mfa_secret"] or "", code):
        raise HTTPException(status_code=400, detail="invalid code")
    with db.tx() as conn:
        changed = conn.execute("UPDATE users SET mfa_enabled=0, mfa_secret=NULL, pending_mfa_secret=NULL,"
                               " recovery_codes_json='[]' WHERE id=? AND mfa_secret=?", (user["id"], row["mfa_secret"]))
        if not changed.rowcount:
            raise HTTPException(status_code=409, detail="authenticator changed")
        conn.execute("UPDATE sessions SET revoked=1 WHERE user_id=? AND id<>?", (user["id"], user["session_id"]))
    audit(user["tenant_id"], user["email"], "auth.mfa_disabled", outcome="warning")
    return {"ok": True}


@router.post("/auth/recovery")
def recovery_login(payload: MFALoginRequest, request: Request, response: Response) -> dict:
    return _complete_mfa(payload, request, response, recovery_only=True)


@router.post("/setup/complete")
def complete_setup(payload: SetupRequest, request: Request) -> dict:
    user = require("admin")(request)
    db = get_db()
    if user["tenant_id"] != user["user_tenant"]:
        raise HTTPException(status_code=403, detail="complete setup in your own tenant")
    tenant = db.one("SELECT * FROM tenants WHERE id=?", (user["tenant_id"],))
    if not tenant:
        raise HTTPException(status_code=400, detail="tenant missing")
    email = payload.admin_email.strip() or user["email"]
    name = payload.admin_name.strip()
    org = payload.organization.strip()
    if len(name) < 2 or len(org) < 2 or email.count("@") != 1 or not all(email.split("@")) or any(c.isspace() for c in email):
        raise HTTPException(status_code=422, detail="valid organization, admin name and email required")
    if user["must_change_password"] and not payload.password:
        raise HTTPException(status_code=400, detail="replace the initial password before completing setup")
    new_hash = None
    if payload.password:
        problems = password_problems(payload.password)
        if problems:
            raise HTTPException(status_code=400, detail="; ".join(problems))
        new_hash = hash_password(payload.password)
    with db.tx() as conn:
        tenant = conn.execute("SELECT id, settings_json FROM tenants WHERE id=?", (user["tenant_id"],)).fetchone()
        t = unj(tenant["settings_json"], {})
        if t.get("setup_complete"):
            raise HTTPException(status_code=400, detail="setup already complete")
        if conn.execute("SELECT id FROM users WHERE tenant_id=? AND lower(email)=lower(?) AND id<>?",
                        (tenant["id"], email, user["id"])).fetchone():
            raise HTTPException(status_code=409, detail="email already exists")
        if new_hash:
            row = conn.execute("SELECT password_hash FROM users WHERE id=?", (user["id"],)).fetchone()
            if verify_password(payload.password, row["password_hash"]):
                raise HTTPException(status_code=400, detail="new password must differ")
            conn.execute("UPDATE users SET password_hash=?, must_change_password=0 WHERE id=?", (new_hash, user["id"]))
            conn.execute("UPDATE sessions SET revoked=1 WHERE user_id=? AND id<>?", (user["id"], user["session_id"]))
        conn.execute("UPDATE users SET email=?, username=?, updated_at=? WHERE id=?",
                     (email, name, utcnow(), user["id"]))
        t.update({"setup_complete": True, "site": "Default site", "organization": org})
        conn.execute("UPDATE tenants SET name=?, settings_json=? WHERE id=?", (org, j(t), tenant["id"]))
    (settings.data_dir / "initial-admin.txt").unlink(missing_ok=True)
    audit(tenant["id"], user["email"], "setup.complete", detail={"organization": org})
    return {"ok": True, "organization": org}


@router.get("/onboarding/status")
def onboarding_status(request: Request) -> dict:
    user = require()(request)
    db = get_db()
    tenant = db.one("SELECT * FROM tenants WHERE id=?", (user["tenant_id"],))
    t = unj(tenant["settings_json"], {}) if tenant else {}
    me_row = db.required("SELECT mfa_enabled, must_change_password FROM users WHERE id=?", (user["id"],))
    return {
        "setup_complete": bool(t.get("setup_complete")),
        "password_changed": not bool(me_row["must_change_password"]),
        "mfa_enrolled": bool(me_row["mfa_enabled"]),
        "agent_enrolled": bool(db.one("SELECT id FROM agents WHERE tenant_id=?", (user["tenant_id"],))),
        "detections_published": bool(db.one(
            "SELECT id FROM rules WHERE tenant_id=? AND status='published'", (user["tenant_id"],))),
        "retention_days": t.get("retention_days", settings.retention_days),
        "notification_channel": bool(t.get("notifications")),
        "steps": [
            "Change the one-time password",
            "Enrol TOTP MFA",
            "Confirm organization and site",
            "Enrol the first agent",
            "Review the baseline detections",
            "Set retention and notification channels",
        ],
    }
