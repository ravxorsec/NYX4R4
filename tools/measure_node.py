"""Run from the repository with PYTHONPATH=backend. Always use a fresh temporary database."""

import json
import os
import resource
import subprocess
import sys
import tempfile
import time
from statistics import median

with tempfile.TemporaryDirectory() as work:
    os.environ.update(
        NYX4R4_DATA=work,
        NYX4R4_CHECK_UPDATES="0",
        NYX4R4_SCHEDULER="0",
        NYX4R4_DEPLOYMENT="training",
    )
    from nyx4r4.config import settings

    if not settings.db_path.resolve().is_relative_to(work):
        raise SystemExit("Expected isolated database")
    subprocess.run(
        [sys.executable, "-m", "nyx4r4", "init"], check=True, stdout=subprocess.DEVNULL
    )
    from nyx4r4.db import get_db
    from nyx4r4.pipeline import ingest_event, hunt
    from nyx4r4.drills import restore_drill
    from nyx4r4.backups import create_backup

    tenant = get_db().required("SELECT id FROM tenants LIMIT 1")["id"]
    clock = time.perf_counter
    start = clock()
    cpu = time.process_time()
    for i in range(10000):
        ingest_event(
            tenant,
            "benchmark",
            dict(
                event_type="inventory", data=dict(hostname=f"lab-{i % 30}", sequence=i)
            ),
        )
    duration = clock() - start
    used = time.process_time() - cpu
    assert (
        get_db().required("SELECT count(*) AS n FROM events WHERE source='benchmark'")[
            "n"
        ]
        == 10000
    )
    samples = []
    for i in range(60):
        start = clock()
        rows = hunt(tenant, "host:lab-" + str(i % 30), 100)
        samples.append(1000 * (clock() - start))
        assert rows
    filename = settings.backup_dir / create_backup()["name"]
    start = clock()
    result = restore_drill(filename)
    print(
        json.dumps(
            dict(
                seconds=duration,
                eps=10000 / duration,
                cpu=used,
                median_ms=median(samples),
                p95_ms=sorted(samples)[56],
                restore_s=clock() - start,
                check=result,
                peak_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            )
        )
    )
