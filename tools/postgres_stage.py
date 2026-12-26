"""Load one verified tenant snapshot into an empty PostgreSQL staging namespace."""

import hashlib
import subprocess
import sys
import tempfile
from pathlib import Path

from stage_tenant import TABLES, verify


def load(tenant, folder):
    manifest = verify(folder, tenant)
    with tempfile.TemporaryFile("w+b") as script:
        script.write(b"""BEGIN;
CREATE SCHEMA nyx_review;
CREATE TABLE nyx_review.inventory (
    kind text NOT NULL,
    record jsonb NOT NULL,
    tenant text GENERATED ALWAYS AS (record->>'tenant_id') STORED NOT NULL,
    source_id text GENERATED ALWAYS AS (record->>'id') STORED NOT NULL,
    PRIMARY KEY (tenant,kind,source_id)
);
CREATE TEMP TABLE transfer (kind text, encoded text) ON COMMIT DROP;
COPY transfer FROM STDIN;
""")
        for name in TABLES:
            digest = hashlib.sha256()
            with (folder / (name + ".jsonl")).open("rb") as source:
                for row in source:
                    digest.update(row)
                    script.write((name + "\t" + row.hex() + "\n").encode("ascii"))
            if digest.hexdigest() != manifest["files"][name]["sha256"]:
                raise ValueError("Changed after verification")
        script.write(b"""\\.
INSERT INTO nyx_review.inventory(kind,record)
SELECT kind,convert_from(decode(encoded,'hex'),'UTF8')::jsonb FROM transfer;
SELECT kind,count(*) FROM nyx_review.inventory GROUP BY kind;
COMMIT;
""")
        script.seek(0)
        subprocess.run(
            ["psql", "-X", "--set=ON_ERROR_STOP=1"], stdin=script, check=True
        )


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(
            "Usage: postgres_stage.py TENANT DIRECTORY (set PGDATABASE for an empty scratch database)"
        )
    import os

    if not os.environ.get("PGDATABASE"):
        sys.exit("Set PGDATABASE to an empty scratch database")
    load(sys.argv[1], Path(sys.argv[2]))
