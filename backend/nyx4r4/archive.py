"""Archive one bounded batch per maintenance tick on a dedicated operator mount."""
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
from datetime import timedelta

from .security import audit


def volumes():
    result = {}
    for name in ("SSD", "HDD", "OTHER"):
        root = Path(os.getenv("NYX4R4_ARCHIVE_" + name, ""))
        if root.is_absolute() and root.is_dir() and root.is_mount() and root != Path("/"):
            result[name] = root
    return result


def capacity(root):
    kind = "unknown"
    try:
        dev = root.stat().st_dev
        block = Path(f"/sys/dev/block/{os.major(dev)}:{os.minor(dev)}").resolve()
        if (block / "partition").exists():
            block = block.parent
        kind = {"0": "non-rotating", "1": "rotating"}.get((block / "queue/rotational").read_text().strip(), kind)
    except OSError:
        pass
    return {"media": kind, "free": shutil.disk_usage(root).free}


def rotate(db, tenant, cutoff, now):
    policy = db.one("SELECT * FROM archive_policy WHERE tenant_id=?", (tenant,))
    if not policy:
        return db.execute("DELETE FROM events WHERE tenant_id=? AND ts < ?", (tenant, cutoff)).rowcount
    try:
        root = volumes()[policy["volume"]]
        directory = root / ("nyx4r4-" + hashlib.sha256(tenant.encode()).hexdigest())
        directory.mkdir(mode=0o700, exist_ok=True)
        if directory.is_symlink() or directory.stat().st_mode & 0o077:
            raise OSError("unsafe permissions")
        rows = db.query("SELECT * FROM events WHERE tenant_id=? AND ts < ? ORDER BY ts LIMIT 100", (tenant, cutoff))
        if rows:
            blob = gzip.compress(b"".join(json.dumps(r, ensure_ascii=True).encode() + b"\n" for r in rows), mtime=0)
            digest = hashlib.sha256(blob).hexdigest()
            dest = directory / (digest + ".jsonl.gz")
            with tempfile.NamedTemporaryFile(dir=directory, delete=False) as f:
                temp = Path(f.name)
                try:
                    f.write(blob)
                    f.flush()
                    os.fsync(f.fileno())
                    if hashlib.sha256(temp.read_bytes()).hexdigest() != digest:
                        raise OSError("archive verification failed")
                    os.replace(temp, dest)
                finally:
                    temp.unlink(missing_ok=True)
            fd = os.open(directory, os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            with db.tx() as conn:
                conn.executemany("DELETE FROM events WHERE tenant_id=? AND id=? AND event_id=?",
                                 [(tenant, r["id"], r["event_id"]) for r in rows])
                audit(tenant, "scheduler", "archive.write", target=digest, detail={"rows": len(rows)}, transaction=conn)
        expiry = (now - timedelta(days=policy["days"])).timestamp()
        for f in directory.glob("*.jsonl.gz"):
            if re.fullmatch(r"[0-9a-f]{64}\.jsonl\.gz", f.name) and not f.is_symlink() and f.stat().st_mtime < expiry:
                f.unlink()
                audit(tenant, "scheduler", "archive.expire", target=f.name)
        return len(rows)
    except (KeyError, OSError):
        audit(tenant, "scheduler", "archive.unavailable", outcome="error")
        return 0
