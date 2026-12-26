"""Security primitives: Argon2id, TOTP, sessions, CSRF, rate limiting, audit chain."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import sqlite3
import struct
import threading
import time
from contextlib import nullcontext
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, VerifyMismatchError

from .config import settings
from .db import get_db, j

_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2, hash_len=32, salt_len=16)
TOTP_STEP = 30
TOTP_DIGITS = 6
RECOVERY_CODE_COUNT = 10


def utcnow() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def iso_in(seconds: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, stored: str) -> bool:
    try:
        return _hasher.verify(stored, password)
    except (VerifyMismatchError, VerificationError, ValueError):
        return False


def needs_rehash(stored: str) -> bool:
    try:
        return _hasher.check_needs_rehash(stored)
    except ValueError:
        return True


def password_problems(password: str) -> list[str]:
    problems = []
    if len(password) < 12:
        problems.append("must be at least 12 characters")
    if not any(c.isupper() for c in password):
        problems.append("must contain an upper-case letter")
    if not any(c.islower() for c in password):
        problems.append("must contain a lower-case letter")
    if not any(c.isdigit() for c in password):
        problems.append("must contain a digit")
    return problems


def new_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


# ---------------------------------------------------------------- TOTP (RFC 6238)
def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _totp_at(secret: str, counter: int, digits: int = TOTP_DIGITS) -> str:
    padded = secret + "=" * ((8 - len(secret) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10**digits)).zfill(digits)


def totp_now(secret: str, at: float | None = None) -> str:
    return _totp_at(secret, int((at if at is not None else time.time()) // TOTP_STEP))


def totp_verify(secret: str, code: str, window: int = 1) -> bool:
    if not secret or not code or not code.isascii() or len(code.strip()) != TOTP_DIGITS or not code.strip().isdigit():
        return False
    code = code.strip()
    counter = int(time.time() // TOTP_STEP)
    for drift in range(-window, window + 1):
        if hmac.compare_digest(_totp_at(secret, counter + drift), code):
            return True
    return False


def totp_uri(secret: str, account: str, issuer: str = "RAVXOR NYXARA") -> str:
    from urllib.parse import quote
    label = quote(f"{issuer}:{account}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}&period={TOTP_STEP}&digits={TOTP_DIGITS}"


def new_recovery_codes() -> list[str]:
    return [secrets.token_hex(5) for _ in range(RECOVERY_CODE_COUNT)]


def hash_recovery_codes(codes: list[str]) -> list[str]:
    return [hashlib.sha256(c.encode()).hexdigest() for c in codes]


def use_recovery_code(stored: list[str], candidate: str) -> tuple[bool, list[str]]:
    cand = hashlib.sha256(candidate.strip().lower().encode()).hexdigest()
    for idx, code in enumerate(stored):
        if hmac.compare_digest(code, cand):
            return True, stored[:idx] + stored[idx + 1 :]
    return False, stored


# ---------------------------------------------------------------- audit chain
GENESIS = "0" * 64


def _audit_payload(ts: str, tenant_id: str, actor: str | None, action: str, target: str | None,
                   outcome: str, detail: dict[str, Any]) -> str:
    return j({"ts": ts, "tenant": tenant_id, "actor": actor, "action": action,
              "target": target, "outcome": outcome, "detail": detail})


def audit(tenant_id: str, actor: str | None, action: str, target: str | None = None,
          outcome: str = "success", detail: dict[str, Any] | None = None,
          *, transaction: sqlite3.Connection | None = None) -> str:
    """Append an audit record, optionally in the caller's write transaction."""
    ts = utcnow()
    detail = detail or {}
    with (nullcontext(transaction) if transaction is not None else get_db().tx()) as conn:
        row = conn.execute(
            "SELECT hash FROM audit_events WHERE tenant_id=? ORDER BY id DESC LIMIT 1", (tenant_id,)
        ).fetchone()
        prev = row["hash"] if row else GENESIS
        payload = _audit_payload(ts, tenant_id, actor, action, target, outcome, detail)
        digest = hashlib.sha256((prev + payload).encode()).hexdigest()
        conn.execute(
            "INSERT INTO audit_events (tenant_id, ts, actor, action, target, outcome, detail_json, prev_hash, hash)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            (tenant_id, ts, actor, action, target, outcome, j(detail), prev, digest),
        )
    return digest


def verify_audit_chain(tenant_id: str) -> tuple[bool, int, str]:
    db = get_db()
    rows = db.query("SELECT * FROM audit_events WHERE tenant_id=? ORDER BY id ASC", (tenant_id,))
    return verify_rows(rows)


def verify_rows(rows) -> tuple[bool, int, str]:
    prev = GENESIS
    count = 0
    for row in rows:
        count += 1
        try:
            detail = json.loads(row["detail_json"])
        except (TypeError, ValueError):
            return False, row["id"], "detail is not valid JSON"
        payload = _audit_payload(row["ts"], row["tenant_id"], row["actor"], row["action"],
                                 row["target"], row["outcome"], detail)
        digest = hashlib.sha256((prev + payload).encode()).hexdigest()
        if row["prev_hash"] != prev or row["hash"] != digest:
            return False, row["id"], "hash mismatch"
        prev = digest
    return True, count, "ok"


# ---------------------------------------------------------------- CSRF / masked secrets
def mask(secret: str) -> str:
    if not secret:
        return ""
    if len(secret) <= 8:
        return "*" * len(secret)
    return f"{secret[:4]}…{secret[-4:]}"


# ---------------------------------------------------------------- rate limiting
class RateLimiter:
    """Fixed-window limiter. In-process; a cluster deployment uses Valkey."""

    def __init__(self, limit: int, window_seconds: int = 60) -> None:
        self.limit = limit
        self.window = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()
        self._calls = 0

    def check(self, key: str) -> bool:
        now = time.time()
        with self._lock:
            self._calls += 1
            # Drop stale sender keys now and then so the map cannot grow without limit.
            if self._calls % 1000 == 0 and len(self._hits) > 500:
                cutoff = now - self.window
                for stale in [k for k, q in self._hits.items() if not q or q[-1] < cutoff]:
                    del self._hits[stale]
            hits = self._hits[key]
            while hits and hits[0] < now - self.window:
                hits.popleft()
            if len(hits) >= self.limit:
                return False
            hits.append(now)
            return True

    def reset(self, key: str) -> None:
        with self._lock:
            self._hits.pop(key, None)


login_limiter = RateLimiter(limit=max(1, settings.rate_limit_login), window_seconds=300)
ingest_limiter = RateLimiter(limit=600, window_seconds=60)


# ---------------------------------------------------------------- misc helpers
def safe_compare(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


def sign_payload(payload: bytes, secret: str) -> str:
    return hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()


def redact(text: str) -> str:
    import re
    text = re.sub(r"(?i)(password|secret|token|api[_-]?key)\s*[=:]\s*\S+", r"\1=***", text)
    text = re.sub(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", "[email]", text)
    return text
