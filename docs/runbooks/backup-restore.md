# Runbook: backup and restore

Targets for the Minimal profile: **RPO** = last backup interval (daily recommended, max 24 h). **RTO** = under 60 minutes on a prepared host.

## What to back up

All under `NYX4R4_DATA` (default `/var/lib/nyx4r4`):

- `nyx4r4.db` — metadata and events (SQLite WAL mode; also `-wal` and `-shm` if the service is running)
- `secret.key` — application secret (needed to keep sessions valid)
- `evidence/` — stored artifacts referenced by cases
- `reports/` — generated reports
- `certs/` — TLS certificate and key, if the installer created them
- `/etc/nyx4r4.env` — environment configuration

## Create and verify the application backup

The service timer and `python -m nyx4r4 backup` create ZIP archives. The SQLite snapshot includes every tenant. The ZIP contains a checksum manifest, the database, local secret and network policy when present, and regular files in the evidence and report directories. Symlinks are skipped. TLS certificates, the service environment, pending imports and external secrets need separate encrypted backups. Quiesce writes for a coordinated snapshot of database and evidence.

Store the ZIP digest printed by the backup command separately from the archive in trusted storage. Encrypt archives before moving them off the host. To restore, first obtain the expected SHA-256 through that trusted channel. An internal manifest alone cannot establish authenticity.

## Restore drill or recovery

Use a private, empty staging directory. Run the following as the account responsible for recovery with access to the ZIP. Replace the two example values with your archive path and trusted digest. Use the same software version as the backup.

```bash
set -eu
umask 077
archive=/path/to/nyx4r4-backup-TIMESTAMP.zip
expected=REPLACE_WITH_TRUSTED_SHA256
printf '%s  %s\n' "$expected" "$archive" | sha256sum --check -
restore=$(mktemp -d)
python3 - "$archive" "$restore" <<'PYVERIFY'
import hashlib, json, sqlite3, sys, zipfile
from pathlib import Path

root = Path(sys.argv[2])
with zipfile.ZipFile(sys.argv[1]) as z:
    files = json.loads(z.read("manifest.json"))["files"]
    if "nyx4r4.db" not in files:
        raise SystemExit("Database missing")
    for name, digest in files.items():
        target = (root / name).resolve()
        if root not in target.parents:
            raise SystemExit("Invalid archive path")
        h = hashlib.sha256()
        with z.open(name) as src:
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as dst:
                for data in iter(lambda: src.read(1048576), b""):
                    h.update(data)
                    dst.write(data)
        if h.hexdigest() != digest:
            raise SystemExit(f"Checksum mismatch for {name}")
with sqlite3.connect(root / "nyx4r4.db") as db:
    if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
        raise SystemExit("Database integrity check failed")
PYVERIFY
chmod 0600 "$restore/secret.key"
cd /opt/nyx4r4/app
NYX4R4_DATA="$restore" PYTHONPATH=backend /opt/nyx4r4/venv/bin/python tools/doctor.py
```

If your installation uses an external application secret, restore it separately before testing. A general ZIP extractor can restore files with broader permissions. Always verify that the secret has mode `0600`. For a drill use isolated storage and disable scheduled updates. Never connect the test instance to production agents or integrations.

For production recovery, stop the service and backup timer. Preserve the current data directory as a rollback copy. Restore into a fresh data directory without stale WAL or SHM files. Restore the environment and TLS material from their separate backups. Review the restored network policy before opening the listener. Set ownership to the service user for the application data, restrict the directory to `0750` or tighter, and keep the secret and TLS key at `0600`. Start the service, verify it, then resume backups.

## Verify after restore

1. Under the default TLS configuration run `curl -fsS --cacert /var/lib/nyx4r4/certs/nyx4r4.crt https://127.0.0.1:9999/healthz` as an account with certificate access.
2. Sign in; confirm alerts, cases, and evidence from before the backup are present.
3. `GET /api/audit/verify` must return `valid: true`.
4. Send a test event and confirm an alert is raised.

Run a drill quarterly. Record the date, software version, duration and outcome. Securely retire the temporary copy when finished.

## Tenant-level restore

Automatic per-tenant restore is unavailable. Restore the full backup to a staging host and export the tenant's cases and reports for the requester. Never delete rows by hand on production.

## Failure notes

- Missing `secret.key`: sessions are invalidated and the server writes a new key; data remains readable. Restore the original key if you need sessions to survive.
- Database with `-wal` files: stop the service before copying, or use `.backup`, to avoid an inconsistent snapshot.
- Audit chain `BROKEN` after restore: you restored a tampered or partial database. Restore an earlier verified backup and investigate the host.

## Scheduled integrity drill

Set NYX4R4_DRILL_RESTORE=1 and restart the scheduler. The first maintenance pass each UTC day checks the newest named local backup in a private scratch directory. Default total expanded size limit is 10 GiB, adjustable with NYX4R4_DRILL_MAX_BYTES. The job hashes each member, opens the restored SQLite copy read-only and checks integrity, foreign keys, required records and tenant audit chains. Look in GET /api/handover as super admin. Failure creates a health signal for the first active tenant. A running state persisting overnight requires investigation. Do not assume a passing check authenticates the source or restores external credentials.

To rehearse a node loss, record the last trusted off-host backup time, isolate a replacement host, install the matching build, keep ingestion and outbound jobs stopped and follow the restore steps above. Recover TLS and service configuration separately. Check user access, incident counts and evidence hashes before moving traffic. Preserve the failed copy until acceptance. Record the latest recovered event time and elapsed time to verified service. The recovery point depends on the last usable off-host copy. No recovery time is guaranteed. Scratch validation timing in the [measurement report](../MATURITY_REVIEW_REPORT.md) excludes provisioning and cutover.

Set NYX4R4_DRILL_VALIDATION=1 independently to exercise the current tenant copies of bundled rules and guardrail checks daily. The isolated evaluator does not insert test alerts or launch actions. A failed check emits a real health alert. Inspect failed keys before applying local tuning.
