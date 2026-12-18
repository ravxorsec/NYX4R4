"""Consistent SQLite backup archives, shared by the API route and the CLI."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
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
    # Build in a private directory on the same filesystem. Readers and retention
    # only see a complete archive, even if a second worker starts at the same time.
    with tempfile.TemporaryDirectory(dir=folder) as work:
        tmp_db = Path(work) / "snapshot.db"
        staged = Path(work) / "snapshot.zip"
        src = sqlite3.connect(str(settings.db_path))
        dst = sqlite3.connect(str(tmp_db))
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        files: dict[str, str] = {}
        with zipfile.ZipFile(staged, "x", zipfile.ZIP_DEFLATED) as zf:
            def add_file(path: Path, name: str) -> None:
                digest = hashlib.sha256()
                with path.open("rb") as src_file, zf.open(name, "w", force_zip64=True) as entry:
                    for chunk in iter(lambda: src_file.read(1 << 20), b""):
                        digest.update(chunk)
                        entry.write(chunk)
                files[name] = digest.hexdigest()

            add_file(tmp_db, "nyx4r4.db")
            for name_in_data in ("secret.key", "network.json"):
                item = settings.data_dir / name_in_data
                if item.is_file() and not item.is_symlink():
                    add_file(item, name_in_data)
            for sub in ("reports", "evidence"):
                base = settings.data_dir / sub
                if base.is_dir() and not base.is_symlink():
                    for path in sorted(base.rglob("*")):
                        if not path.is_symlink() and path.is_file():
                            add_file(path, f"{sub}/{path.relative_to(base).as_posix()}")
            manifest = {"product": "RAVXOR NYXARA", "version": __version__, "created_at": utcnow(),
                        "created_by": created_by, "files": files,
                        "note": "Contains tenant data and the application secret. Encrypt before moving off host."}
            zf.writestr("manifest.json", json.dumps(manifest, indent=2))
        os.chmod(staged, 0o600)
        digest = sha256_file(staged)
        os.link(staged, dest)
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


def list_backups(limit: int | None = 50) -> list[dict[str, Any]]:
    folder = settings.backup_dir
    items = []
    if folder.exists():
        for path in sorted(folder.glob("nyx4r4-backup-*.zip"), reverse=True)[:limit]:
            try:
                stat = path.stat()
            except FileNotFoundError:
                # A retention task can remove an archive between glob and stat.
                continue
            items.append({"name": path.name, "size": stat.st_size,
                          "created_at": datetime.fromtimestamp(stat.st_mtime, timezone.utc)
                          .replace(microsecond=0).isoformat().replace("+00:00", "Z")})
    return items


def ensure_db() -> None:
    """Open the database so the backup always has a migrated file."""
    get_db()
