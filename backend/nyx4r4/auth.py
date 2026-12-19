"""Sessions, login challenges, tenant resolution, and capability checks."""
from __future__ import annotations

import secrets
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable

from fastapi import HTTPException, Request

from .config import settings
from .db import get_db
from .models import CAPABILITIES, Role
from .security import audit, hash_password, iso_in, new_token, token_hash, utcnow, verify_password

# A real Argon2id hash used to keep login timing similar for unknown accounts.
_DUMMY_HASH = hash_password("nyx4r4-dummy-password-not-real")

SESSION_COOKIE = "nyx4r4_session"
CSRF_HEADER = "x-csrf-token"
PASSWORD_CHANGE_ALLOWED = {
    "/api/auth/password", "/api/auth/me", "/api/auth/logout", "/api/auth/mfa/enroll",
    "/api/auth/mfa/confirm", "/api/onboarding/status", "/api/setup/state", "/api/setup/complete",
}


def _parse(ts: str) -> datetime:
    if not isinstance(ts, str):
        raise ValueError("expected a timestamp")
    value = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    if value.tzinfo is None:
        raise ValueError("missing timezone")
    return value


def create_session(user: dict[str, Any], *, ip: str | None, user_agent: str | None) -> tuple[str, str]:
    with get_db().tx() as conn:
        return issue_session(conn, user, ip=ip, user_agent=user_agent)


def issue_session(conn: sqlite3.Connection, user: dict[str, Any], *, ip: str | None,
                  user_agent: str | None) -> tuple[str, str]:
    """Write a session within the caller's transaction."""
    token = new_token(32)
    csrf = new_token(24)
    conn.execute(
        "INSERT INTO sessions (id, user_id, tenant_id, token_hash, csrf_token, ip, user_agent,"
        " created_at, expires_at, last_seen) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (new_token(12), user["id"], user["tenant_id"], token_hash(token), csrf, ip,
         (user_agent or "")[:200], utcnow(), iso_in(settings.session_hours * 3600), utcnow()),
    )
    conn.execute("UPDATE users SET last_login=?, updated_at=? WHERE id=?", (utcnow(), utcnow(), user["id"]))
    return token, csrf


def revoke_session(token: str) -> None:
    get_db().execute("UPDATE sessions SET revoked=1 WHERE token_hash=?", (token_hash(token),))


def resolve_session(request: Request) -> dict[str, Any] | None:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        auth = request.headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            token = auth[7:].strip()
    if not token:
        return None
    db = get_db()
    row = db.one(
        "SELECT s.id AS session_id, s.tenant_id, s.csrf_token, s.expires_at, s.revoked,"
        " s.user_id AS id, u.email, u.username, u.role, u.status AS user_status, u.mfa_enabled,"
        " u.must_change_password, u.tenant_id AS user_tenant FROM sessions s"
        " JOIN users u ON u.id = s.user_id WHERE s.token_hash=? AND s.revoked=0 AND s.tenant_id=u.tenant_id AND s.tenant_id IN (SELECT id FROM tenants WHERE status='active')",
        (token_hash(token),),
    )
    if not row:
        return None
    try:
        expires = _parse(row["expires_at"])
    except (TypeError, ValueError):
        db.execute("UPDATE sessions SET revoked=1 WHERE id=?", (row["session_id"],))
        return None
    if expires <= datetime.now(timezone.utc):
        db.execute("UPDATE sessions SET revoked=1 WHERE id=?", (row["session_id"],))
        return None
    if row["user_status"] != "active":
        return None
    if settings.require_mfa and not row["mfa_enabled"]:
        allowed = {"/api/auth/me", "/api/auth/logout", "/api/auth/password", "/api/auth/login",
                   "/api/auth/mfa", "/api/auth/recovery"}
        if not row["must_change_password"]:
            allowed.update({"/api/auth/mfa/enroll", "/api/auth/mfa/confirm"})
        if request.url.path not in allowed:
            raise HTTPException(status_code=403, detail="Password change and MFA enrolment required")
    # Keep cookie and server expiry aligned. Activity never extends a bearer token.
    now = utcnow()
    db.execute("UPDATE sessions SET last_seen=? WHERE id=? AND revoked=0 AND last_seen IS NOT ?",
               (now, row["session_id"], now))
    return {**row, "id": row["id"], "session_id": row["session_id"], "tenant_id": row["user_tenant"]}


def capabilities_for(role: str) -> set[str]:
    try:
        return CAPABILITIES[Role(role)]
    except ValueError:
        return set()


def active_tenant(request: Request, user: dict[str, Any]) -> str:
    requested = request.headers.get("x-tenant-id")
    if requested and requested != user["tenant_id"]:
        if "manage_tenants" not in capabilities_for(user["role"]):
            raise HTTPException(status_code=403, detail="tenant switch requires super admin")
        exists = get_db().one("SELECT id FROM tenants WHERE id=? AND status='active'", (requested,))
        if not exists:
            raise HTTPException(status_code=404, detail="tenant not found")
        audit(user["tenant_id"], user["email"], "tenant.switch", target=requested,
              detail={"method": request.method, "route": getattr(request.scope.get("route"), "path", "")})
        return requested
    return user["tenant_id"]


def require(*needed: str) -> Callable[[Request], dict[str, Any]]:
    def dependency(request: Request) -> dict[str, Any]:
        user = getattr(request.state, "user", None) or resolve_session(request)
        if not user:
            raise HTTPException(status_code=401, detail="authentication required")
        tenant_id = active_tenant(request, user)
        user = {**user, "tenant_id": tenant_id}
        request.state.user = user
        request.state.tenant_id = tenant_id
        have = capabilities_for(user["role"])
        missing = [c for c in needed if c not in have]
        if missing:
            raise HTTPException(status_code=403, detail=f"missing capability: {missing[0]}")
        if user.get("must_change_password") and request.url.path not in PASSWORD_CHANGE_ALLOWED:
            raise HTTPException(status_code=403, detail="password change required before continuing")
        return user

    return dependency


def check_csrf(request: Request, session: dict[str, Any]) -> None:
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return
    provided = request.headers.get(CSRF_HEADER, "")
    if not provided or not provided.isascii() or not secrets.compare_digest(provided, session["csrf_token"]):
        raise HTTPException(status_code=403, detail="invalid CSRF token")


def authenticate(email: str, password: str) -> dict[str, Any] | None:
    """Check the password against every active account with this email.

    Emails are unique per tenant, not globally. Two tenants may use the same
    email, so the password decides which account is meant and each matching
    account keeps its own lockout counter.
    """
    db = get_db()
    rows = db.query("SELECT * FROM users WHERE lower(email)=lower(?) AND tenant_id IN (SELECT id FROM tenants WHERE status='active') ORDER BY created_at", (email,))
    now = datetime.now(timezone.utc)
    checked = 0
    matched: dict[str, Any] | None = None
    for row in rows:
        if row["status"] != "active":
            continue
        if row["locked_until"]:
            try:
                if _parse(row["locked_until"]) > now:
                    continue
            except (TypeError, ValueError):
                # Keep an account locked if its release time cannot be verified.
                continue
        checked += 1
        if verify_password(password, row["password_hash"]):
            matched = row
            break
    if checked == 0:
        # Real Argon2id work when no account can match, to blunt timing probes.
        verify_password(password, _DUMMY_HASH)
        return None
    if matched is None:
        for row in rows:
            if row["status"] != "active":
                continue
            attempts = int(row["failed_attempts"]) + 1
            locked = iso_in(900) if attempts >= 5 else None
            db.execute("UPDATE users SET failed_attempts=?, locked_until=?, updated_at=? WHERE id=?",
                       (attempts, locked, utcnow(), row["id"]))
        return None
    db.execute("UPDATE users SET failed_attempts=0, locked_until=NULL WHERE id=?", (matched["id"],))
    return matched


def new_challenge(user_id: str) -> str:
    db = get_db()
    challenge = new_token(24)
    db.execute(
        "INSERT INTO login_challenges (id, user_id, created_at, expires_at) VALUES (?,?,?,?)",
        (token_hash(challenge), user_id, utcnow(), iso_in(300)),
    )
    return challenge


def peek_challenge(challenge: str) -> dict[str, Any] | None:
    """Read a pending login challenge without consuming it."""
    db = get_db()
    key = token_hash(challenge)
    row = db.one("SELECT * FROM login_challenges WHERE id=? AND consumed=0", (key,))
    if not row:
        return None
    try:
        expires = _parse(row["expires_at"])
    except (TypeError, ValueError):
        return None
    if expires <= datetime.now(timezone.utc):
        return None
    user = db.one("SELECT * FROM users WHERE id=?", (row["user_id"],))
    return user if user and user["status"] == "active" else None


def cleanup_sessions() -> int:
    db = get_db()
    cur = db.execute("DELETE FROM sessions WHERE expires_at < ? OR revoked=1", (utcnow(),))
    db.execute("DELETE FROM login_challenges WHERE expires_at < ?", (utcnow(),))
    return cur.rowcount or 0
