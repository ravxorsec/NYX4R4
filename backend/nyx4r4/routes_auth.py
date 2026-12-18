"""Authentication, first-run setup, MFA, and session endpoints."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel

from .auth import (SESSION_COOKIE, create_session, consume_challenge, new_challenge, peek_challenge,
                   require, revoke_session, resolve_session)
from .config import settings
from .db import get_db, j, unj
from .models import LoginRequest, MFALoginRequest, SetupRequest
from .security import (audit, hash_password, hash_recovery_codes, login_limiter, new_recovery_codes,
                       new_token, new_totp_secret, password_problems, totp_now, totp_uri, totp_verify,
                       use_recovery_code, utcnow, verify_password)
from .seed import ensure_bootstrap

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
        "must_change_password": bool(row["must_change_password"]),
    }


@router.get("/setup/state")
def setup_state() -> dict:
    db = get_db()
    tenant = db.one("SELECT * FROM tenants ORDER BY created_at LIMIT 1")
    if not tenant:
        ensure_bootstrap()
        tenant = db.one("SELECT * FROM tenants ORDER BY created_at LIMIT 1")
    tenant_settings = unj(tenant["settings_json"], {}) if tenant else {}
    return {
        "product": "RAVXOR NYX4R4",
        "setup_complete": bool(tenant_settings.get("setup_complete")),
        "organization": tenant["name"] if tenant else "",
        "initial_password_file": "initial-admin.txt",
        "has_admin": bool(db.one("SELECT id FROM users LIMIT 1")),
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
    ip = request.client.host if request.client else "unknown"
    if not login_limiter.check(f"login:{ip}"):
        raise HTTPException(status_code=429, detail="too many attempts, try again later")
    # Peek first so a mistyped code does not burn the challenge; consume after success.
    # The whole read-check-consume step holds the database lock so two concurrent
    # requests cannot both spend the same recovery code or challenge.
    db = get_db()
    with db.tx():
        row = peek_challenge(payload.challenge)
        if not row:
            raise HTTPException(status_code=401, detail="challenge expired")
        ok = totp_verify(row["mfa_secret"] or "", payload.code)
        remaining = None
        if not ok:
            codes = unj(row["recovery_codes_json"], [])
            ok, remaining = use_recovery_code(codes, payload.code)
        if not ok:
            failed_row = row
        else:
            # consume_challenge needs the same transaction to stay atomic.
            consumed = consume_challenge(payload.challenge)
            if not consumed:
                raise HTTPException(status_code=401, detail="challenge expired")
    if not ok:
        audit(failed_row["tenant_id"], failed_row["email"], "auth.mfa_failed", outcome="failure")
        raise HTTPException(status_code=401, detail="invalid code")
    token, csrf = create_session(consumed, ip=ip, user_agent=request.headers.get("user-agent"))
    _cookie(response, token)
    audit(row["tenant_id"], row["email"], "auth.login", detail={"mfa": True})
    return {"mfa_required": False, "must_change_password": bool(row["must_change_password"]),
            "csrf": csrf, "user": _public_user(row)}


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
    db.execute("UPDATE users SET password_hash=?, must_change_password=0, updated_at=? WHERE id=?",
               (hash_password(new), utcnow(), user["id"]))
    db.execute("UPDATE sessions SET revoked=1 WHERE user_id=? AND id<>?", (user["id"], user["session_id"]))
    (settings.data_dir / "initial-admin.txt").unlink(missing_ok=True)
    audit(user["tenant_id"], user["email"], "auth.password_changed")
    return {"ok": True}


@router.post("/auth/mfa/enroll")
def mfa_enroll(request: Request) -> dict:
    user = require()(request)
    db = get_db()
    secret = new_totp_secret()
    db.execute("UPDATE users SET pending_mfa_secret=? WHERE id=?", (secret, user["id"]))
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
    db.execute(
        "UPDATE users SET mfa_secret=?, mfa_enabled=1, pending_mfa_secret=NULL, recovery_codes_json=?, updated_at=?"
        " WHERE id=?", (secret, j(hash_recovery_codes(codes)), utcnow(), user["id"]))
    audit(user["tenant_id"], user["email"], "auth.mfa_enabled")
    return {"ok": True, "recovery_codes": codes,
            "note": "Store these recovery codes offline now. They are shown only once."}


@router.post("/auth/mfa/disable")
def mfa_disable(payload: dict, request: Request) -> dict:
    user = require()(request)
    code = str(payload.get("code", ""))
    db = get_db()
    row = db.one("SELECT * FROM users WHERE id=?", (user["id"],))
    if not row or not row["mfa_enabled"] or not totp_verify(row["mfa_secret"] or "", code):
        raise HTTPException(status_code=400, detail="invalid code")
    db.execute("UPDATE users SET mfa_enabled=0, mfa_secret=NULL, recovery_codes_json='[]' WHERE id=?", (user["id"],))
    audit(user["tenant_id"], user["email"], "auth.mfa_disabled", outcome="warning")
    return {"ok": True}


@router.post("/auth/recovery")
def recovery_login(payload: dict, request: Request, response: Response) -> dict:
    ip = request.client.host if request.client else "unknown"
    if not login_limiter.check(f"login:{ip}"):
        raise HTTPException(status_code=429, detail="too many attempts, try again later")
    challenge = str(payload.get("challenge", ""))
    code = str(payload.get("code", ""))
    db = get_db()
    # Verify, consume the challenge, and remove the recovery code atomically so
    # one code cannot be replayed by two concurrent login attempts. The SQLite
    # write lock also covers the login_challenges update inside consume_challenge.
    with db.tx():
        row = peek_challenge(challenge)
        if not row:
            raise HTTPException(status_code=401, detail="challenge expired")
        ok, remaining = use_recovery_code(unj(row["recovery_codes_json"], []), code)
        if not ok:
            raise HTTPException(status_code=401, detail="invalid recovery code")
        consumed = consume_challenge(challenge)
        if not consumed:
            raise HTTPException(status_code=401, detail="challenge expired")
        db.execute("UPDATE users SET recovery_codes_json=? WHERE id=?", (j(remaining), row["id"]))
    token, csrf = create_session(consumed, ip=ip, user_agent=request.headers.get("user-agent"))
    _cookie(response, token)
    audit(row["tenant_id"], row["email"], "auth.login", detail={"recovery_code": True})
    return {"csrf": csrf, "user": _public_user(row), "remaining_codes": len(remaining)}


@router.post("/setup/complete")
def complete_setup(payload: SetupRequest, request: Request) -> dict:
    user = require("admin")(request)
    db = get_db()
    tenant = db.one("SELECT * FROM tenants WHERE id=?", (user["tenant_id"],))
    if not tenant:
        raise HTTPException(status_code=400, detail="tenant missing")
    t = unj(tenant["settings_json"], {})
    if t.get("setup_complete"):
        raise HTTPException(status_code=400, detail="setup already complete")
    if payload.admin_email:
        email = payload.admin_email.strip()
        if "@" not in email:
            raise HTTPException(status_code=422, detail="valid admin_email is required")
        clash = db.one("SELECT id FROM users WHERE tenant_id=? AND lower(email)=lower(?) AND id<>?",
                       (user["tenant_id"], email, user["id"]))
        if clash:
            raise HTTPException(status_code=409, detail="email already exists")
        db.execute("UPDATE users SET email=?, updated_at=? WHERE id=?", (email, utcnow(), user["id"]))
    if payload.password:
        problems = password_problems(payload.password)
        if problems:
            raise HTTPException(status_code=400, detail="; ".join(problems))
        db.execute("UPDATE users SET password_hash=?, must_change_password=0 WHERE id=?",
                   (hash_password(payload.password), user["id"]))
    t.update({"setup_complete": True, "site": "Default site", "organization": payload.organization})
    db.execute("UPDATE tenants SET name=?, settings_json=? WHERE id=?",
               (payload.organization, j(t), tenant["id"]))
    (settings.data_dir / "initial-admin.txt").unlink(missing_ok=True)
    audit(tenant["id"], user["email"], "setup.complete", detail={"organization": payload.organization})
    return {"ok": True, "organization": payload.organization}


@router.get("/onboarding/status")
def onboarding_status(request: Request) -> dict:
    user = require()(request)
    db = get_db()
    tenant = db.one("SELECT * FROM tenants WHERE id=?", (user["tenant_id"],))
    t = unj(tenant["settings_json"], {}) if tenant else {}
    me_row = db.one("SELECT mfa_enabled, must_change_password FROM users WHERE id=?", (user["id"],))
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
