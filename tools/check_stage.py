"""CI only. Execute via pg_virtualenv in a new, disposable database."""

import sqlite3
import subprocess
import tempfile
from pathlib import Path
from postgres_stage import load
from stage_tenant import stage, TABLES

with tempfile.TemporaryDirectory() as scratch:
    root = Path(scratch)
    fixture = root / "db"
    with sqlite3.connect(fixture) as db:
        db.execute("CREATE TABLE tenants(id text)")
        db.execute("INSERT INTO tenants VALUES('lab')")
        for table in TABLES:
            db.execute(f"CREATE TABLE {table}(id int, tenant_id text, sample text)")
            db.executemany(
                f"INSERT INTO {table} VALUES (1,?,?)",
                [("lab", "abc\n\\. ' বাংলা"), ("other", "excluded")],
            )
    stage(fixture, "lab", root / "export")
    load("lab", root / "export")
    rows = subprocess.check_output(
        [
            "psql",
            "-XAtc",
            "SELECT count(*) FROM nyx_review.inventory WHERE tenant='lab' AND record->>'sample' LIKE '%বাংলা'",
        ]
    )
    if rows.strip() != b"4":
        raise ValueError("staging verification failed")
