"""MCP endpoints: the agent-facing JSON-RPC surface and its console helpers."""
from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse

from . import mcp
from .auth import require
from .db import get_db, j, unj
from .security import audit, new_token, token_hash, utcnow

router = APIRouter(tags=["mcp"])

STATUS_FOR_CODE = {-32001: 401, -32002: 429, -32003: 403, -32600: 400, -32601: 400, -32602: 400}
_STDIO_BRIDGE = Path(__file__).resolve().parents[2] / "agent" / "nyx4r4_mcp_stdio.py"


def _rpc_error(request_id: Any, code: int, message: str) -> JSONResponse:
    return JSONResponse({"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}},
                        status_code=STATUS_FOR_CODE.get(code, 400))


@router.post("/mcp")
async def mcp_endpoint(request: Request, authorization: str | None = Header(default=None),
                       x_api_key: str | None = Header(default=None)) -> JSONResponse:
    """MCP Streamable HTTP endpoint. One JSON-RPC message per request."""
    try:
        auth = mcp.authenticate(authorization, x_api_key)
    except mcp.MCPError as exc:
        return _rpc_error(None, exc.code, exc.message)
    parts: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > 2_100_000:
            return _rpc_error(None, -32600, "request body exceeds the 2 MB limit")
        parts.append(chunk)
    raw = b"".join(parts)
    try:
        payload = json.loads(raw or b"null")
    except ValueError:
        return _rpc_error(None, -32700, "parse error: body is not valid JSON")
    if isinstance(payload, list):
        return _rpc_error(None, -32600, "batch requests are not supported; send one message per request")
    response = mcp.handle(payload, auth)
    if response is None:
        return Response(status_code=202)
    return JSONResponse(response)


@router.get("/mcp")
def mcp_describe(authorization: str | None = Header(default=None),
                 x_api_key: str | None = Header(default=None)) -> dict:
    """Describe the server. Requires a key so the surface is not public."""
    try:
        mcp.authenticate(authorization, x_api_key)
    except mcp.MCPError as exc:
        raise HTTPException(status_code=STATUS_FOR_CODE.get(exc.code, 401), detail=exc.message)
    return mcp.server_info()


@router.get("/api/mcp/info")
def mcp_info(request: Request) -> dict:
    require("read")(request)
    info = mcp.server_info()
    info["client_config"] = {
        "http": {"url": "/mcp", "headers": {"Authorization": "Bearer <nyx_...>"}},
        "stdio": {"command": "python3", "args": [str(_STDIO_BRIDGE)],
                  "env": {"NYX4R4_URL": "http://127.0.0.1:9999", "NYX4R4_API_KEY": "<nyx_...>"}},
    }
    return info


@router.get("/api/mcp/calls")
def mcp_calls(request: Request, limit: int = 50) -> dict:
    user = require("read")(request)
    limit = max(1, min(int(limit), 200))
    rows = get_db().query(
        "SELECT id, agent_name, tool, decision, risk, flagged, verdict, created_at FROM ai_calls"
        " WHERE tenant_id=? AND mcp_server=? ORDER BY created_at DESC LIMIT ?",
        (user["tenant_id"], mcp.SERVER_NAME, limit))
    return {"calls": rows, "count": len(rows)}


@router.post("/api/mcp/token")
def mcp_token(payload: dict, request: Request) -> dict:
    """Create a scoped API key for an AI agent. The key is shown once."""
    user = require("admin")(request)
    name = str(payload.get("name") or "mcp-agent").strip()[:80] or "mcp-agent"
    write = payload.get("write", False)
    if not isinstance(write, bool):
        raise HTTPException(status_code=422, detail="value must be true or false")
    scopes = ["mcp:read"] + (["mcp:write"] if write else [])
    token = "nyx_" + new_token(30)
    key_id = str(uuid.uuid4())
    db = get_db()
    db.execute(
        "INSERT INTO api_keys (id, tenant_id, name, key_hash, scopes_json, created_by, created_at)"
        " VALUES (?,?,?,?,?,?,?)",
        (key_id, user["tenant_id"], name, token_hash(token), j(scopes), user["email"], utcnow()))
    audit(user["tenant_id"], user["email"], "mcp.token.create", target=key_id,
          detail={"name": name, "scopes": scopes})
    return {
        "id": key_id,
        "key": token,
        "scopes": scopes,
        "note": "Shown once. Store it in the agent's secret store.",
        "client_config": {
            "mcpServers": {
                "nyx4r4": {
                    "command": "python3",
                    "args": [str(_STDIO_BRIDGE)],
                    "env": {"NYX4R4_URL": "http://127.0.0.1:9999", "NYX4R4_API_KEY": token},
                }
            }
        },
    }


@router.get("/api/mcp/tokens")
def mcp_tokens(request: Request) -> dict:
    user = require("admin")(request)
    rows = get_db().query(
        "SELECT id, name, scopes_json, created_at, last_used, revoked FROM api_keys"
        " WHERE tenant_id=? ORDER BY created_at DESC", (user["tenant_id"],))
    keys = []
    for row in rows:
        scopes = unj(row.pop("scopes_json"), [])
        if any(str(s).startswith("mcp") or s == "*" for s in scopes):
            keys.append({**row, "scopes": scopes})
    return {"tokens": keys}
