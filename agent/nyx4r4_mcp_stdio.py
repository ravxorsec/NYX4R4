#!/usr/bin/env python3
"""RAVXOR NYXARA MCP stdio bridge.

Lets a desktop AI agent that speaks MCP over stdio (Claude Desktop, Cursor,
Continue, and others) use a running NYXARA server. The bridge forwards each
JSON-RPC message to the server's `/mcp` endpoint and writes the reply back.

No third-party package is needed. Standard library only.

Environment
-----------
NYX4R4_URL      Base URL of the server, default http://127.0.0.1:9999
NYX4R4_API_KEY  Scoped API key (nyx_...), required
NYX4R4_CA_BUNDLE  Optional CA file for a self-signed TLS certificate

Usage
-----
    NYX4R4_URL=http://127.0.0.1:9999 NYX4R4_API_KEY=nyx_... \
        python3 agent/nyx4r4_mcp_stdio.py

    python3 agent/nyx4r4_mcp_stdio.py --check   # one health call, then exit
"""
from __future__ import annotations

import json
import os
import ssl
import sys
import urllib.error
import urllib.request
import urllib.parse

DEFAULT_URL = "http://127.0.0.1:9999"
TIMEOUT = 120


class _RejectRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _validate_origin(url: str) -> None:
    parts = urllib.parse.urlsplit(url)
    if (not parts.hostname or parts.username is not None or parts.password is not None
            or parts.path not in ("", "/") or parts.query or parts.fragment
            or parts.scheme not in ("http", "https") or parts.port == 0
            or (parts.scheme == "http" and parts.hostname not in {"localhost", "127.0.0.1", "::1"})):
        raise ValueError("use an HTTPS server origin or loopback HTTP")


def _transport(context):
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _RejectRedirects(),
                                       urllib.request.HTTPSHandler(context=context))


def _endpoint() -> str:
    base = os.environ.get("NYX4R4_URL", DEFAULT_URL).rstrip("/")
    return base + "/mcp"


def _context() -> ssl.SSLContext | None:
    if not _endpoint().startswith("https://"):
        return None
    bundle = os.environ.get("NYX4R4_CA_BUNDLE")
    return ssl.create_default_context(cafile=bundle) if bundle else ssl.create_default_context()


def post(message: dict) -> dict | None:
    key = os.environ.get("NYX4R4_API_KEY", "").strip()
    if not key:
        return {"jsonrpc": "2.0", "id": message.get("id"),
                "error": {"code": -32001, "message": "NYX4R4_API_KEY is not set"}}
    try:
        _validate_origin(os.environ.get("NYX4R4_URL", DEFAULT_URL))
    except ValueError:
        return {"jsonrpc": "2.0", "id": message.get("id"),
                "error": {"code": -32603, "message": "invalid or insecure server origin"}}
    body = json.dumps(message).encode()
    request = urllib.request.Request(
        _endpoint(), data=body, method="POST",
        headers={"Content-Type": "application/json", "Accept": "application/json",
                 "Authorization": f"Bearer {key}"})
    try:
        with _transport(_context()).open(request, timeout=TIMEOUT) as response:
            if response.status == 202:
                return None
            return json.loads(response.read() or b"null")
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            return json.loads(raw)
        except ValueError:
            return {"jsonrpc": "2.0", "id": message.get("id"),
                    "error": {"code": -32603, "message": f"server returned HTTP {exc.code}"}}
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {"jsonrpc": "2.0", "id": message.get("id"),
                "error": {"code": -32603, "message": f"cannot reach NYXARA at {_endpoint()}: {exc}"}}


def _write(payload: dict) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def check() -> int:
    reply = post({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                  "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                             "clientInfo": {"name": "nyx4r4-stdio-check", "version": "1"}}})
    if not reply or "error" in reply:
        print(f"FAIL: {json.dumps(reply)}", file=sys.stderr)
        return 1
    info = reply.get("result", {}).get("serverInfo", {})
    print(f"OK: {info.get('name')} {info.get('version')} via {_endpoint()}")
    return 0


def main(argv: list[str]) -> int:
    if "--check" in argv:
        return check()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except ValueError:
            _write({"jsonrpc": "2.0", "id": None,
                    "error": {"code": -32700, "message": "parse error"}})
            continue
        reply = post(message)
        if reply is not None:
            _write(reply)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
