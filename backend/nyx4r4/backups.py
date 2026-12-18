"""Consistent SQLite backup archives, shared by the API route and the CLI."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .config import settings
from .db import get_db
from .security import utcnow


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def create_backup(created_by: str = "scheduler", *, keep: int | None = None) -> dict[str, Any]:
    """Write a zip with a consistent DB copy, secret, reports, and evidence.

    Keeps the newest `NYX4R4_BACKUP_KEEP` (default 14) archives and removes older ones.
    """
    folder = settings.backup_dir
    folder.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    name = f"nyx4r4-backup-{stamp}.zip"
    dest = folder / name
    if dest.exists():
        raise FileExistsError("backup with this timestamp already exists; retry in a second")
    tmp_db = folder / f".tmp-{uuid.uuid4().hex}.db"
    try:
        src = sqlite3.connect(str(settings.db_path))
        dst = sqlite3.connect(str(tmp_db))
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        files: dict[str, str] = {}
        with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.write(tmp_db, "nyx4r4.db")
            files["nyx4r4.db"] = sha256_file(tmp_db)
            secret = settings.data_dir / "secret.key"
            if secret.exists():
                zf.write(secret, "secret.key")
                files["secret.key"] = sha256_file(secret)
            for sub in ("reports", "evidence"):
                base = settings.data_dir / sub
                if base.exists():
                    for path in sorted(base.rglob("*")):
                        if path.is_file() and path.stat().st_size <= 20 * 1024 * 1024:
                            arc = f"{sub}/{path.relative_to(base).as_posix()}"
                            zf.write(path, arc)
                            files[arc] = sha256_file(path)
            manifest = {"product": "RAVXOR NYX4R4", "version": __version__, "created_at": utcnow(),
                        "created_by": created_by, "files": files,
                        "note": "Contains tenant data and the application secret. Encrypt before moving off host."}
            zf.writestr("manifest.json", json.dumps(manifest, indent=2))
    finally:
        tmp_db.unlink(missing_ok=True)
    os.chmod(dest, 0o600)
    digest = sha256_file(dest)
    removed = prune_backups(keep if keep is not None else settings.backup_keep)
    return {"name": name, "size": dest.stat().st_size, "sha256": digest, "pruned": removed,
            "note": "Encrypt this archive before copying it off the host."}


def prune_backups(keep: int) -> list[str]:
    keep = max(1, keep)
    folder = settings.backup_dir
    archives = sorted(folder.glob("nyx4r4-backup-*.zip"), reverse=True)
    removed = []
    for path in archives[keep:]:
        try:
            path.unlink()
            removed.append(path.name)
        except OSError:
            pass
    return removed


def list_backups(limit: int = 50) -> list[dict[str, Any]]:
    folder = settings.backup_dir
    items = []
    if folder.exists():
        for path in sorted(folder.glob("nyx4r4-backup-*.zip"), reverse=True)[:limit]:
            stat = path.stat()
            items.append({"name": path.name, "size": stat.st_size,
                          "created_at": datetime.fromtimestamp(stat.st_mtime, timezone.utc)
                          .replace(microsecond=0).isoformat().replace("+00:00", "Z")})
    return items


def ensure_db() -> None:
    """Open the database so the backup always has a migrated file."""
    get_db()
