"""Create an offline, single-tenant staging set from a restored SQLite snapshot."""
import argparse
import hashlib
import json
import os
import sqlite3
from pathlib import Path

TABLES = {
    "assets": "SELECT * FROM assets WHERE tenant_id=? ORDER BY id",
    "alerts": "SELECT * FROM alerts WHERE tenant_id=? ORDER BY id",
    "incidents": "SELECT * FROM incidents WHERE tenant_id=? ORDER BY id",
    "events": "SELECT * FROM events WHERE tenant_id=? ORDER BY id",
}


def stage(snapshot, tenant, out):
    with sqlite3.connect(Path(snapshot).resolve().as_uri() + "?mode=ro", uri=True) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        if not db.execute("SELECT 1 FROM tenants WHERE id=?", (tenant,)).fetchone():
            raise ValueError("unknown tenant")
        out.mkdir(mode=0o700, exist_ok=False)
        manifest = {"tenant": tenant, "version": 1, "files": {}}
        for name, query in TABLES.items():
            count, checksum = 0, hashlib.sha256()
            with (out / (name + ".jsonl")).open("xb") as stream:
                for row in db.execute(query, (tenant,)):
                    record = dict(row)
                    if name == "events":
                        record["message_id"] = f"{tenant}:{row['id']}:{row['event_id']}"
                    chunk = (json.dumps(record, sort_keys=True, allow_nan=False) + "\n").encode()
                    stream.write(chunk)
                    checksum.update(chunk)
                    count += 1
            manifest["files"][name] = {"count": count, "sha256": checksum.hexdigest()}
        (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


def verify(folder, tenant):
    manifest = json.loads((folder / "manifest.json").read_text())
    if manifest["tenant"] != tenant or manifest["version"] != 1:
        raise ValueError("wrong tenant or version")
    for name in TABLES:
        count, checksum = 0, hashlib.sha256()
        with (folder / (name + ".jsonl")).open("rb") as stream:
            for chunk in stream:
                if json.loads(chunk)["tenant_id"] != tenant:
                    raise ValueError("mixed tenant export")
                checksum.update(chunk)
                count += 1
        if manifest["files"][name] != {"count": count, "sha256": checksum.hexdigest()}:
            raise ValueError("staging set has changed")
    return manifest


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tenant")
    parser.add_argument("folder", type=Path)
    parser.add_argument("--snapshot", type=Path, help="omit to verify an existing export")
    args = parser.parse_args()
    if args.snapshot:
        stage(args.snapshot, args.tenant, args.folder)
    print(json.dumps(verify(args.folder, args.tenant)))
