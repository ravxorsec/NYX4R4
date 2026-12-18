# Runbook: upgrade and rollback

Applies to SHA256-verified updates with `tools/update.py` or `install.sh --update`.

## Before you start

1. Read `CHANGELOG.md` and the release notes. Note breaking changes and migration notes.
2. Confirm free disk (at least 2× current data size).
3. Take a backup: `docs/runbooks/backup-restore.md`.
4. Verify the bundle checksum against the published value.
5. Announce a short maintenance window; the service stops during the file swap.

## Quick path

```bash
sudo ./install.sh --update
# paste the SHA256 shown on the GitHub release page when asked
sudo systemctl restart nyx4r4
```

The tool stops before writing any file if the SHA256 does not match your input or the release `SHA256SUMS`.

## Manual upgrade procedure

```bash
# 1. Unpack and verify the new release
tar xzf nyx4r4-<version>.tar.gz
cd nyx4r4-<version>
sha256sum -c SHA256SUMS

# 2. Keep the current application for rollback
sudo cp -a /opt/nyx4r4/app /opt/nyx4r4/app.previous

# 3. Stop the service
sudo systemctl stop nyx4r4

# 4. Install dependencies (offline bundle uses --no-index --find-links wheels)
sudo /opt/nyx4r4/venv/bin/pip install -r requirements.txt

# 5. Replace application files
sudo rm -rf /opt/nyx4r4/app && sudo mkdir -p /opt/nyx4r4/app
sudo cp -r backend frontend agent detections playbooks requirements.txt LICENSE README.md /opt/nyx4r4/app/

# 6. Run migrations / init and content import (idempotent)
sudo -u nyx4r4 env $(grep -v '^$' /etc/nyx4r4.env | xargs) \
  PYTHONPATH=/opt/nyx4r4/app/backend /opt/nyx4r4/venv/bin/python -m nyx4r4 init

# 7. Start and verify
sudo systemctl start nyx4r4
curl -fsS http://127.0.0.1:9999/healthz
```

## Verification after upgrade

1. `GET /api/health` shows the new version and `audit_chain_probe: ok`.
2. `cd /opt/nyx4r4/app/backend && sudo -u nyx4r4 env $(grep -v '^$' /etc/nyx4r4.env | xargs) PYTHONPATH=. /opt/nyx4r4/venv/bin/python -m nyx4r4 verify`.
3. Sign in; confirm alerts, cases, and reports are present.
4. Send a test event; confirm detection still works.
5. Run one playbook in dry run.
6. `GET /api/audit/verify` returns `valid: true`.
7. Record the upgrade (version, time, operator) in the change log; the audit trail records sign-ins and actions.

## Rollback procedure

```bash
sudo systemctl stop nyx4r4
sudo rm -rf /opt/nyx4r4/app
sudo mv /opt/nyx4r4/app.previous /opt/nyx4r4/app
# install the previous requirements if dependencies changed
sudo /opt/nyx4r4/venv/bin/pip install -r /opt/nyx4r4/app/requirements.txt
# restore the database only if the new version migrated the schema irreversibly
sudo systemctl start nyx4r4
curl -fsS http://127.0.0.1:9999/healthz
```

If the database must be restored, follow `docs/runbooks/backup-restore.md`. Data written between the backup and the rollback is lost; say so in the incident record.

## Failure handling

- Service does not become healthy: read `journalctl -u nyx4r4 -n 80`. Fix the cause or roll back.
- Health OK but sign-in fails: check `secret.key` and session cookies; users may need to sign in again.
- Detection does not fire after upgrade: confirm rules loaded (Detections status) and `detection_errors_total` is 0.
