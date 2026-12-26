"""FastAPI application: middleware, security headers, static console, routers."""
from __future__ import annotations

import asyncio
import json
import logging
import shutil
import sqlite3
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from . import __version__, mcp
from .auth import check_csrf, resolve_session
from .config import settings
from .db import get_db
from .maintenance import scheduler
from .network_settings import client_allowed
from .pipeline import metrics
from .seed import ensure_bootstrap
from .syslog import syslog_listener
from .security import utcnow, verify_audit_chain

logger = logging.getLogger("nyx4r4")

ROOT = Path(__file__).resolve().parents[2]
FRONTEND = ROOT / "frontend"

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; "
    "base-uri 'self'; form-action 'self'"
)

MAX_BODY_BYTES = 16 * 1024 * 1024


class _BodyTooLarge(Exception):
    """Raised when a request body exceeds the global byte limit."""


class BodyLimitMiddleware:
    """Raw ASGI guard: reject oversized bodies even without a Content-Length header (chunked uploads)."""

    def __init__(self, app, limit: int) -> None:
        self.app = app
        self.limit = limit

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = {k.lower(): v for k, v in scope.get("headers", [])}
        length = headers.get(b"content-length", b"")
        if length.isdigit() and int(length) > self.limit:
            await JSONResponse({"detail": "request body exceeds the 16 MB limit"},
                               status_code=413)(scope, receive, send)
            return
        received = 0
        state = scope.setdefault("state", {})
        state.pop("body_too_large", None)

        async def limited_receive():
            nonlocal received
            message = await receive()
            if message.get("type") == "http.request":
                received += len(message.get("body", b"") or b"")
                if received > self.limit:
                    state["body_too_large"] = True
                    raise _BodyTooLarge()
            return message

        started = False

        async def send_wrapper(message):
            nonlocal started
            if message.get("type") == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, send_wrapper)
        except _BodyTooLarge:
            if not started:
                await JSONResponse({"detail": "request body exceeds the 16 MB limit"},
                                   status_code=413)(scope, receive, send)

EXEMPT_CSRF = {
    "/api/auth/login", "/api/auth/mfa", "/api/auth/recovery",
    "/api/ingest", "/api/agents/enroll", "/api/agents/heartbeat", "/api/ai/calls",
    "/api/integrations/", "/mcp",
}


@asynccontextmanager
async def _lifespan(app: FastAPI):
    ensure_bootstrap()
    async with syslog_listener(settings):
        if settings.scheduler_enabled:
            scheduler.start()
        try:
            yield
        finally:
            scheduler.stop()


def _stream_authorized(user: dict) -> bool:
    # Do not extend idle sessions merely because a tab has a live stream.
    return bool(get_db().one(
        "SELECT 1 FROM sessions s JOIN users u ON u.id=s.user_id JOIN tenants t ON t.id=u.tenant_id"
        " WHERE s.id=? AND s.user_id=? AND s.tenant_id=? AND u.tenant_id=s.tenant_id"
        " AND s.revoked=0 AND s.expires_at>? AND u.status='active' AND u.must_change_password=0"
        " AND t.status='active'", (user["session_id"], user["id"], user["tenant_id"], utcnow())))


def _stream_batch(tenant_id: str, cursor: int) -> list[dict]:
    # Alert timestamps have one-second precision and cannot identify a page boundary.
    return get_db().query(
        "SELECT rowid AS cursor, id, title, severity, risk_score, rule_key, created_at FROM alerts"
        " WHERE tenant_id=? AND rowid>? ORDER BY rowid LIMIT 20", (tenant_id, cursor))


def create_app() -> BodyLimitMiddleware:
    settings.ensure_dirs()
    app = FastAPI(lifespan=_lifespan, title="RAVXOR NYXARA", version=__version__, docs_url=None, redoc_url=None,
                  openapi_url="/api/v1/openapi.json")
    app.mount("/static", StaticFiles(directory=FRONTEND), name="static")

    @app.middleware("http")
    async def security_middleware(request: Request, call_next):
        started = time.time()
        response = None
        try:
            path = request.url.path
            if "honeypot" not in settings.modules and (
                    path == "/honeypot" or path.startswith(("/honeypot/", "/api/honeypot/simulate"))):
                return JSONResponse({"detail": "Honeypot is disabled on this server"}, status_code=404)
            if "business" not in settings.modules and path.startswith("/api/integrations/"):
                return JSONResponse({"detail": "Business event intake is disabled"}, status_code=403)
            client_host = request.client.host if request.client else ""
            if request.url.path != "/healthz" and not client_allowed(client_host):
                response = JSONResponse({"detail": "client address is blocked by network settings (LAN access or allowlist)"}, status_code=403)
                return response
            if request.url.path not in ("/healthz", "/nyx4r4-ca.crt"):
                try:
                    from .defense import is_blocked_ip
                    # No tenant may deny service to another through its own indicators.
                    from .db import get_db
                    single = get_db().one("SELECT id FROM tenants WHERE status='active' LIMIT 1 OFFSET 1") is None
                    if single:
                        owner = get_db().one("SELECT id FROM tenants WHERE status='active'")
                    else:
                        owner = resolve_session(request)
                    scope = (owner["id"] if single else owner["tenant_id"]) if owner else None
                    if scope and is_blocked_ip(client_host, scope):
                        response = JSONResponse({"detail": "client address is blocked by the defense block list"}, status_code=403)
                        return response
                except Exception:
                    logger.exception("block list check failed")
            if request.method not in ("GET", "HEAD", "OPTIONS"):
                session = resolve_session(request)
                if session is not None and request.url.path.startswith("/api/") \
                        and request.url.path not in EXEMPT_CSRF \
                        and not request.url.path.startswith("/api/integrations/"):
                    check_csrf(request, session)
                request.state.user = session
                length = request.headers.get("content-length", "")
                if length.isdigit() and int(length) > MAX_BODY_BYTES:
                    raise HTTPException(status_code=413, detail="request body exceeds the 16 MB limit")
            response = await call_next(request)
            if getattr(request.state, "body_too_large", False):
                response = JSONResponse({"detail": "request body exceeds the 16 MB limit"}, status_code=413)
        except _BodyTooLarge:
            response = JSONResponse({"detail": "request body exceeds the 16 MB limit"}, status_code=413)
        except Exception as exc:  # convert CSRF and unexpected errors to JSON
            status = exc.status_code if isinstance(exc, HTTPException) else 500
            detail = exc.detail if isinstance(exc, HTTPException) else "internal error"
            if status >= 500:
                logger.exception("unhandled error on %s %s", request.method, getattr(request.scope.get("route"), "path", "unknown"))
            response = JSONResponse({"detail": detail}, status_code=status)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Content-Security-Policy"] = CSP
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["X-XSS-Protection"] = "0"
        response.headers["Cache-Control"] = "no-store"
        if settings.tls_cert:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["Server-Timing"] = f"app;dur={(time.time() - started) * 1000:.1f}"
        return response

    from .routes_auth import router as auth_router
    from .routes_ops import router as ops_router
    from .routes_content import canary_router, router as content_router
    from .routes_admin import router as admin_router
    from .routes_extra import router as extra_router
    from .routes_mcp import router as mcp_router
    from .routes_v1 import public_router as v1_public_router, router as v1_router
    from .routes_defense import public_router as defense_public_router, router as defense_router

    app.include_router(v1_public_router)
    app.include_router(defense_public_router)
    app.include_router(auth_router)
    app.include_router(ops_router)
    app.include_router(content_router)
    app.include_router(canary_router)
    app.include_router(admin_router)
    app.include_router(extra_router)
    app.include_router(mcp_router)
    app.include_router(defense_router)
    app.include_router(v1_router)

    @app.get("/healthz", response_class=PlainTextResponse)
    @app.head("/healthz", response_class=PlainTextResponse)
    def healthz() -> str:
        return "ok"

    @app.get("/readyz")
    def readiness() -> JSONResponse:
        try:
            available = shutil.disk_usage(settings.data_dir).free
            database = bool(get_db().one("SELECT id FROM tenants LIMIT 1"))
        except (OSError, sqlite3.Error):
            return JSONResponse({"ready": False}, status_code=503)
        ready = database and available >= 512 * 1024 ** 2
        return JSONResponse({"ready": ready}, status_code=200 if ready else 503)

    @app.get("/api/health")
    def health() -> dict:
        db = get_db()
        audit_ok, length, msg = verify_audit_chain("__probe__")
        return {
            "status": "ok",
            "version": __version__,
            "profile": settings.profile,
            "database": db.required("SELECT 1 AS ok")["ok"] == 1,
            "audit_chain_probe": msg,
            "uptime_metrics": metrics.snapshot(),
            "tls": bool(settings.tls_cert),
            "scheduler": {"enabled": settings.scheduler_enabled, "interval": settings.maintenance_interval,
                          "last_run": scheduler.last_run},
            "mcp": {"endpoint": "/mcp", "tools": len(mcp.TOOLS), "protocol": mcp.LATEST_PROTOCOL},
        }

    @app.get("/api/stream")
    async def stream(request: Request) -> StreamingResponse:
        """Server-sent events: new alerts and light stats for the console."""
        user = getattr(request.state, "user", None) or resolve_session(request)
        if not user:
            raise HTTPException(status_code=401, detail="authentication required")
        if user.get("must_change_password"):
            raise HTTPException(status_code=403, detail="password change required before continuing")
        tenant_id = user["tenant_id"]

        async def event_generator():
            db = get_db()
            cursor = db.one("SELECT COALESCE(MAX(rowid),0) AS n FROM alerts")["n"]
            ticks = 0
            try:
                yield "retry: 5000\n\n"
                while True:
                    if await request.is_disconnected():
                        break
                    await asyncio.sleep(2)
                    ticks += 1
                    try:
                        db = get_db()
                        if not _stream_authorized(user):
                            yield "event: session-ended\ndata: {}\n\n"
                            return
                        fresh = _stream_batch(tenant_id, cursor)
                        for alert in fresh:
                            cursor = alert.pop("cursor")
                            yield f"event: alert\ndata: {json.dumps(alert)}\n\n"
                        if ticks % 3 == 0:
                            open_alerts = db.one(
                                "SELECT COUNT(*) c FROM alerts WHERE tenant_id=? AND status IN ('new','triaged','investigating')",
                                (tenant_id,))["c"]
                            events = db.required("SELECT COUNT(*) c FROM events WHERE tenant_id=?", (tenant_id,))["c"]
                            yield "event: stats\ndata: " + json.dumps({"open_alerts": open_alerts, "events": events,
                                                                        "metrics": metrics.snapshot()}) + "\n\n"
                        if ticks % 15 == 0:
                            yield ": ping\n\n"
                    except Exception:
                        logger.exception("stream poll failed")
            except asyncio.CancelledError:
                return

        return StreamingResponse(event_generator(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})

    @app.get("/api/metrics", response_class=PlainTextResponse)
    def prometheus_metrics() -> str:
        snap = metrics.snapshot()
        gauges = {"syslog_queue_depth", "syslog_queue_capacity"}
        lines = [f"nyx4r4_{key} {value}" if key in gauges else f"nyx4r4_{key}_total {value}"
                 for key, value in snap.items()]
        lines.append(f"nyx4r4_disk_free_bytes {shutil.disk_usage(settings.data_dir).free}")
        lines.append("nyx4r4_up 1")
        return "\n".join(lines) + "\n"

    @app.get("/")
    @app.head("/")
    def index() -> FileResponse:
        return FileResponse(FRONTEND / "index.html")

    @app.get("/favicon.ico")
    def favicon():
        path = FRONTEND / "brand" / "favicon.ico"
        if path.exists():
            return FileResponse(path, media_type="image/x-icon")
        return PlainTextResponse("", status_code=204)

    return BodyLimitMiddleware(app, MAX_BODY_BYTES)


app = create_app()
