#!/usr/bin/env python3
"""RAVXOR NYXARA self-check. Read-only: reports problems, changes nothing.

Run against the installed data directory or a local one:

    PYTHONPATH=backend NYX4R4_DATA=/var/lib/nyx4r4 python3 tools/doctor.py
    PYTHONPATH=backend NYX4R4_DATA=./data python3 tools/doctor.py --url https://127.0.0.1:9999

Exit code 0 means every required check passed.
"""
from __future__ import annotations

import argparse
import importlib
import json
import os
import shutil
import ssl
import sys
import urllib.request
import urllib.parse
from pathlib import Path

REQUIRED_MODULES = ["fastapi", "uvicorn", "yaml", "argon2", "pydantic"]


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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="NYXARA self-check")
    parser.add_argument("--url", default="", help="also probe a running server")
    parser.add_argument("--json", action="store_true", help="print a JSON report")
    parser.add_argument("--ca", help="CA certificate for the server")
    args = parser.parse_args(argv)
    if args.url:
        try:
            _validate_origin(args.url)
        except ValueError as exc:
            parser.error(str(exc))

    backend = Path(__file__).resolve().parents[1] / "backend"
    if str(backend) not in sys.path:
        sys.path.insert(0, str(backend))

    results: list[tuple[str, bool, str]] = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        results.append((name, bool(ok), detail))

    check("python >= 3.11", sys.version_info >= (3, 11),
          f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")
    for module in REQUIRED_MODULES:
        try:
            importlib.import_module(module)
            check(f"module {module}", True)
        except Exception as exc:
            check(f"module {module}", False, f"{exc.__class__.__name__}: {exc}")

    try:
        from nyx4r4 import __version__
        from nyx4r4.config import settings
        from nyx4r4.detection import parse_rule
        from nyx4r4.seed import content_dir
        from nyx4r4.security import verify_audit_chain
    except Exception as exc:
        check("nyx4r4 import", False, f"{exc.__class__.__name__}: {exc}")
        return _finish(results, args.json)

    check("config load", True, f"v{__version__} profile={settings.profile}")
    data_dir = settings.data_dir
    check("data dir exists", data_dir.is_dir(), str(data_dir))
    writable = data_dir.is_dir() and os.access(data_dir, os.W_OK)
    check("data dir writable", writable, str(data_dir))
    free_gb = shutil.disk_usage(data_dir).free / (1024 ** 3) if data_dir.is_dir() else 0
    check("free disk >= 5 GB", free_gb >= 5, f"{free_gb:.1f} GB")
    secret = data_dir / "secret.key"
    check("secret.key present", secret.exists())
    if secret.exists():
        mode = secret.stat().st_mode & 0o777
        check("secret.key mode 0600", mode == 0o600, oct(mode))
    if settings.tls_cert:
        check("TLS cert present", Path(settings.tls_cert).is_file(), settings.tls_cert)
        check("TLS key present", Path(settings.tls_key).is_file(), settings.tls_key)
    elif settings.host in ("127.0.0.1", "localhost", "::1"):
        check("TLS configured", True, "not set; loopback only (add TLS before remote access)")
    else:
        check("TLS configured", False, "no TLS cert while bound to a non-loopback host")

    db_ok = False
    try:
        from nyx4r4.db import get_db
        db = get_db()
        schema = db.one("SELECT MAX(version) AS v FROM schema_migrations")
        db_ok = True
        check("database readable", True, f"schema {schema['v'] if schema else '?'}")
        tenants = db.query("SELECT id, name FROM tenants")
        check("tenant exists", bool(tenants), f"{len(tenants)} tenant(s)")
        for tenant in tenants:
            ok, length, msg = verify_audit_chain(tenant["id"])
            check(f"audit chain ({tenant['name']})", ok, f"{length} records, {msg}")
    except Exception as exc:
        check("database readable", False, f"{exc.__class__.__name__}: {exc}")

    rules = sorted(content_dir("detections").glob("*.yml"))
    bad = []
    for path in rules:
        try:
            parse_rule(path.read_text())
        except Exception as exc:
            bad.append(f"{path.name}: {exc}")
    check("detection rules valid", bool(rules) and not bad, f"{len(rules)} rules" if not bad else "; ".join(bad[:3]))

    if args.url and db_ok:
        base = args.url.rstrip("/")
        try:
            opener = _transport(ssl.create_default_context(cafile=args.ca))
        except OSError as exc:
            parser.error(f"cannot load CA certificate: {exc}")
        try:
            with opener.open(f"{base}/healthz", timeout=4) as response:
                body = response.read(1024 * 1024).decode().strip()
            check("server /healthz", body == "ok", body[:40])
        except Exception as exc:
            check("server /healthz", False, f"{exc.__class__.__name__}: {exc}")
        try:
            with opener.open(f"{base}/api/health", timeout=4) as response:
                health = json.loads(response.read(1024 * 1024))
            check("server /api/health", health.get("status") == "ok",
                  f"version={health.get('version')} mcp_tools={health.get('mcp', {}).get('tools')}")
        except Exception as exc:
            check("server /api/health", False, f"{exc.__class__.__name__}: {exc}")

    return _finish(results, args.json)


def _finish(results: list[tuple[str, bool, str]], as_json: bool) -> int:
    failures = [r for r in results if not r[1]]
    if as_json:
        print(json.dumps({"ok": not failures,
                          "checks": [{"name": n, "ok": o, "detail": d} for n, o, d in results]}, indent=2))
    else:
        for name, ok, detail in results:
            mark = "PASS" if ok else "FAIL"
            print(f"[{mark}] {name}" + (f" — {detail}" if detail else ""))
        print(f"\n{len(results) - len(failures)}/{len(results)} checks passed.")
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
