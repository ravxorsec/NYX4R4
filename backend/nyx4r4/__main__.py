"""CLI entry point: `python -m nyx4r4 serve|init|seed-demo|verify`."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .config import settings
from .db import Database


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="nyx4r4", description="RAVXOR NYXARA platform services")
    sub = parser.add_subparsers(dest="command")

    serve = sub.add_parser("serve", help="start the API and console")
    serve.add_argument("--host", default=settings.host)
    serve.add_argument("--port", type=int, default=settings.port)
    serve.add_argument("--reload", action="store_true")

    sub.add_parser("init", help="create the database, admin, and baseline content")
    demo = sub.add_parser("seed-demo", help="add synthetic demo events (Training only, needs NYX4R4_DEMO_MODE=1)")
    sub.add_parser("verify", help="check the audit chain and content integrity")
    sub.add_parser("backup", help="write a zip backup and prune older archives")
    sub.add_parser("update-check", help="ask GitHub for the latest release and SHA256 list")

    imp = sub.add_parser("import-artifact", help="parse a captured tool export and ingest it")
    imp.add_argument("--file", required=True, help="path to the exported file (max 2 MB)")
    imp.add_argument("--tool", default="auto", help="parser key or 'auto' (default)")
    imp.add_argument("--target", default="", help="optional asset or host label")

    mcp_token = sub.add_parser("mcp-token", help="create a scoped API key for an AI agent (MCP)")
    mcp_token.add_argument("--name", default="mcp-agent", help="label shown in the audit log")
    mcp_token.add_argument("--write", action="store_true", help="also allow artifact import (mcp:write)")
    for command in (demo, imp, mcp_token):
        command.add_argument("--tenant", default="", help="active tenant ID (required when more than one tenant exists)")

    args = parser.parse_args(argv)
    if args.command == "serve":
        return serve_command(args)
    if args.command == "init":
        return init_command()
    if args.command == "seed-demo":
        return seed_demo_command(args.tenant)
    if args.command == "verify":
        return verify_command()
    if args.command == "backup":
        return backup_command()
    if args.command == "update-check":
        from .updater import check_for_update
        import json as _json
        print(_json.dumps(check_for_update(store=True), indent=2))
        return 0
    if args.command == "import-artifact":
        return import_artifact_command(args)
    if args.command == "mcp-token":
        return mcp_token_command(args)
    parser.print_help()
    return 0


def serve_command(args: argparse.Namespace) -> int:
    import logging
    import os

    import uvicorn

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    if os.environ.get("NYX4R4_SCHEDULER", "1") != "0":
        settings.scheduler_enabled = True

    if args.host not in ("127.0.0.1", "localhost", "::1") and not settings.allow_public_bind:
        print("Refusing to bind a non-loopback address without NYX4R4_ALLOW_PUBLIC_BIND=1.")
        print("Use a reverse proxy for TLS, or set the variable if you understand the risk.")
        return 2
    if not settings.tls_cert and args.host not in ("127.0.0.1", "localhost", "::1"):
        print("Warning: no TLS certificate configured. Do not send credentials over plain HTTP.")
    if not 1 <= args.port <= 65535:
        print("Port must be between 1 and 65535.")
        return 2
    # The middleware and agent URL generator must see the actual CLI overrides.
    settings.host, settings.port = args.host, args.port
    uvicorn.run(
        "nyx4r4.app:app", host=args.host, port=args.port, reload=args.reload,
        ssl_certfile=settings.tls_cert or None, ssl_keyfile=settings.tls_key or None,
        proxy_headers=os.getenv("NYX4R4_TRUST_LOOPBACK_PROXY") == "1", forwarded_allow_ips="127.0.0.1",
        log_level="info", access_log=False,
    )
    return 0


def init_command() -> int:
    from .seed import ensure_bootstrap

    settings.ensure_dirs()
    result = ensure_bootstrap()
    print(f"Data directory: {settings.data_dir}")
    path = settings.data_dir / "initial-admin.txt"
    if path.exists():
        print(path.read_text())
    else:
        print("Admin already exists; one-time password file was removed after first change.")
    for tenant in result["tenants"]:
        print(f"Tenant: {tenant['name']} ({tenant['id']})")
    return 0


def seed_demo_command(tenant_id: str = "") -> int:
    from .db import get_db
    from .seed import ensure_bootstrap, seed_demo

    if settings.deployment != "training" or not settings.demo_mode:
        print("Training requires NYX4R4_DEPLOYMENT=training and NYX4R4_DEMO_MODE=1 for synthetic demo data.")
        return 2
    db = get_db()
    if not db.one("SELECT id FROM tenants LIMIT 1"):
        ensure_bootstrap()
    tenant = _cli_tenant(db, tenant_id)
    if not tenant:
        return 2
    result = seed_demo(tenant["id"])
    print(f"Synthetic demo data added to tenant {tenant['name']}: {result}")
    return 0


def backup_command() -> int:
    import json

    from .backups import create_backup
    from .db import get_db

    settings.ensure_dirs()
    get_db()
    try:
        result = create_backup("cli")
    except FileExistsError as exc:
        print(f"Backup failed: {exc}")
        return 1
    print(json.dumps(result, indent=2))
    return 0


def _cli_tenant(db: Database, tenant_id: str) -> dict | None:
    """Only infer a tenant on a single-tenant installation."""
    if tenant_id:
        tenant = db.one("SELECT id, name, status FROM tenants WHERE id=?", (tenant_id,))
    else:
        tenants = db.query("SELECT id, name, status FROM tenants LIMIT 2")
        if not tenants:
            print("No tenants found. Run `python -m nyx4r4 init` first.")
            return None
        if len(tenants) != 1:
            print("Multiple tenants configured. Specify --tenant with an active tenant ID.")
            return None
        tenant = tenants[0]
    if not tenant or tenant["status"] != "active":
        print("No matching active tenant. Check the --tenant ID and tenant status.")
        return None
    return tenant


def import_artifact_command(args: argparse.Namespace) -> int:
    import json

    from .autoimport import import_artifact_content
    from .db import get_db
    from .parsers import MAX_TEXT

    path = Path(args.file).expanduser()
    if not path.is_file():
        print(f"File not found: {path}")
        return 2
    db = get_db()
    tenant = _cli_tenant(db, args.tenant)
    if not tenant:
        return 2
    try:
        with path.open("rb") as source:
            raw = source.read(MAX_TEXT + 1)
        if len(raw) > MAX_TEXT:
            print("File exceeds the 2 MB import limit. Split it into smaller files.")
            return 2
        content = raw.decode("utf-8-sig")
        result = import_artifact_content(tenant["id"], args.tool, content, args.target or None,
                                         actor="cli", api_intake=False)
    except (OSError, ValueError) as exc:
        print(f"Import failed: {exc}")
        return 1
    print(json.dumps({"tenant": tenant["name"], "file": path.name, **result}, indent=2))
    return 0


def mcp_token_command(args: argparse.Namespace) -> int:
    import json

    from .db import get_db
    from .mcp import issue_token

    settings.ensure_dirs()
    tenant = _cli_tenant(get_db(), args.tenant)
    if not tenant:
        return 2
    try:
        issued = issue_token(tenant["id"], "cli", args.name, args.write)
    except ValueError as exc:
        print(f"Cannot issue token: {exc}")
        return 2
    print(f"Tenant: {tenant['name']} ({tenant['id']})")
    print(f"Scopes: {', '.join(issued['scopes'])}")
    print(f"Token (shown once): {issued['key']}")
    print("Client config (stdio bridge):")
    print(json.dumps(issued["client_config"], indent=2))
    return 0


def verify_command() -> int:
    from .db import get_db
    from .detection import parse_rule
    from .security import verify_audit_chain
    from .seed import content_dir

    db = get_db()
    ok_all = True
    for tenant in db.query("SELECT id, name FROM tenants"):
        ok, length, msg = verify_audit_chain(tenant["id"])
        print(f"Audit chain {tenant['name']}: {'OK' if ok else 'BROKEN'} ({length} records, {msg})")
        ok_all = ok_all and ok
    for path in sorted(content_dir("detections").glob("*.yml")):
        try:
            parse_rule(path.read_text())
            print(f"Rule OK: {path.name}")
        except Exception as exc:
            ok_all = False
            print(f"Rule INVALID: {path.name}: {exc}")
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
