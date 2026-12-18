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

## Backup procedure (consistent copy)

```bash
sudo systemctl stop nyx4r4
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
DEST=/var/backups/nyx4r4/$STAMP
sudo install -d -m 0700 "$DEST"
sudo tar -czf "$DEST/nyx4r4-data.tar.gz" -C /var/lib/nyx4r4 nyx4r4.db secret.key evidence reports certs
sudo cp /etc/nyx4r4.env "$DEST/nyx4r4.env"
sudo sha256sum "$DEST"/* > "$DEST/SHA256SUMS"
sudo systemctl start nyx4r4
curl -fsS http://127.0.0.1:9999/healthz && echo " service healthy"
```

Then copy `$DEST` to encrypted off-host storage. Encrypt before leaving the host (for example `age` or `gpg` with a key held offline).

Alternative online copy with SQLite backup API:

```bash
sqlite3 /var/lib/nyx4r4/nyx4r4.db ".backup '/var/backups/nyx4r4/nyx4r4-online.db'"
```

## Restore procedure

```bash
sudo systemctl stop nyx4r4
STAMP=<backup stamp>
sudo sha256sum -c /var/backups/nyx4r4/$STAMP/SHA256SUMS
sudo mv /var/lib/nyx4r4 /var/lib/nyx4r4.before-restore
sudo install -d -m 0750 -o nyx4r4 -g nyx4r4 /var/lib/nyx4r4
sudo tar -xzf /var/backups/nyx4r4/$STAMP/nyx4r4-data.tar.gz -C /var/lib/nyx4r4
sudo chown -R nyx4r4:nyx4r4 /var/lib/nyx4r4
sudo chmod 0600 /var/lib/nyx4r4/secret.key
sudo systemctl start nyx4r4
```

## Verify after restore

1. `curl -fsS http://127.0.0.1:9999/healthz`.
2. Sign in; confirm alerts, cases, and evidence from before the backup are present.
3. `GET /api/audit/verify` must return `valid: true`.
4. Send a test event and confirm an alert is raised.

## Restore drill (quarterly)

Restore into a temporary data directory on a non-production host:

```bash
mkdir /tmp/nyx-restore && tar -xzf ... -C /tmp/nyx-restore
cd /opt/nyx4r4/app/backend
NYX4R4_DATA=/tmp/nyx-restore PYTHONPATH=. /opt/nyx4r4/venv/bin/python -m nyx4r4 verify
NYX4R4_DATA=/tmp/nyx-restore PYTHONPATH=. /opt/nyx4r4/venv/bin/python -m nyx4r4 serve --port 9998
```

Log in, check alerts and audit verification, then stop the instance and delete the temporary copy. Record the date, duration, and result.

## Tenant-level restore

Not supported automatically in 0.1.0. Restore the full backup to a staging host and export the tenant's cases and reports for the requester. Never delete rows by hand on production.

## Failure notes

- Missing `secret.key`: sessions are invalidated and the server writes a new key; data remains readable. Restore the original key if you need sessions to survive.
- Database with `-wal` files: stop the service before copying, or use `.backup`, to avoid an inconsistent snapshot.
- Audit chain `BROKEN` after restore: you restored a tampered or partial database. Restore an earlier verified backup and investigate the host.
