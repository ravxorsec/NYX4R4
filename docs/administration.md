# Administration guide

## 1. Service operations

- Start/stop/status: `systemctl start|stop|restart|status nyx4r4`
- Logs: `journalctl -u nyx4r4 -f`
- Environment: `/etc/nyx4r4.env` (0640, root:nyx4r4). Edit and restart to apply.
- Data directory: `/var/lib/nyx4r4` — database, secret key, evidence, reports, backups, logs, certificates.
- Health: `GET /healthz` (plain `ok`) and `GET /api/health` (version, database, audit probe, metrics, TLS flag).
- Metrics: `GET /api/metrics` (Prometheus text): ingested, dropped, alerts created/grouped, queue depth, detection errors.

## 2. Configuration (environment variables)

| Variable | Default | Purpose |
|---|---|---|
| `NYX4R4_DATA` | `./data` | Data directory |
| `NYX4R4_HOST` | `127.0.0.1` | Bind address. Non-loopback requires `NYX4R4_ALLOW_PUBLIC_BIND=1` |
| `NYX4R4_PORT` | `9999` | Console/API port |
| `NYX4R4_PROFILE` | `minimal` | Resource profile label |
| `NYX4R4_TLS_CERT` / `NYX4R4_TLS_KEY` | empty | Enable TLS and Secure cookies/HSTS |
| `NYX4R4_SESSION_HOURS` | `12` | Session lifetime |
| `NYX4R4_RETENTION_DAYS` | `90` | Default retention shown in onboarding |
| `NYX4R4_INGEST_QUEUE_LIMIT` | `10000` | Concurrent ingest slots before 429 |
| `NYX4R4_LOGIN_RATE_LIMIT` | `10` | Login attempts per 5 minutes per IP |
| `NYX4R4_DEPLOYMENT` | `in-house` | Only `training` permits synthetic seeding. Use a separate data directory. |
| `NYX4R4_DEMO_MODE` | `0` | Training only. Allow `/api/demo/seed` and `seed-demo` |
| NYX4R4_AI_DISABLED | 0 | Set to 1 and restart to disable AI assistance |
| `NYX4R4_SCHEDULER` | on in `serve` | Set `0` to disable the maintenance thread |
| `NYX4R4_MAINTENANCE_INTERVAL` | `300` | Seconds between maintenance runs |
| `NYX4R4_CHECK_UPDATES` | `1` online, `0` with offline installer | Scheduled GitHub release checks |
| `NYX4R4_BACKUP_DIR` | `data/backups` | Where backup zips are written |
| `NYX4R4_OLLAMA_URL`, `NYX4R4_LLM_MODEL` | `http://127.0.0.1:11434`, empty | Optional local AI runtime. A model can also be set per tenant in the console |

## 3. Users, roles, and permissions

| Role | Capabilities |
|---|---|
| Super admin | read, investigate, respond, approve, admin, manage users, manage tenants, manage agents, audit |
| Security admin | read, investigate, respond, approve, admin, manage users, manage agents, audit |
| Responder | read, investigate, respond, approve |
| Analyst | read, investigate |
| Auditor | read, audit |
| Read-only | read |
| Coverage reviewer | read (legacy role) |
| SOC manager | read, investigate, respond, approve, audit |
| Threat hunter | read, investigate |
| IR lead | read, investigate, respond, approve |
| Compliance officer | read, audit |
| Endpoint admin | read, investigate, respond, manage agents |
| Network analyst | read, investigate |

Rules: high-impact SOAR steps need an approver who is not the requester. Only a super admin creates super admins and can switch tenant context with `X-Tenant-Id`. Password reset generates a one-time password and revokes sessions. Disabling a user revokes sessions immediately.

## 4. API keys and agent enrolment

- Settings → **Create API key**: shown once; use `X-API-Key` on `/api/ingest` and `/api/ai/calls`. The default scope is `ingest`. A key with only `mcp:read` or `mcp:write` works on `/mcp` only and gets 403 on ingest routes. Revoke when a sender is retired.
- AI & MCP → **New read-only token** / **New read+write token**: creates a scoped MCP key for an AI agent and shows a ready client config. CLI: `python -m nyx4r4 mcp-token --name <label> [--write]`.
- Agents → **Create enrollment token**: valid for one hour, single use. On the host:
  ```bash
  python3 agent/nyx4r4_agent.py enroll --url https://nyx4r4.example:9999 --token <token>
  python3 agent/nyx4r4_agent.py run --url https://nyx4r4.example:9999 --interval 5
  ```
- Agent state is in `~/.nyx4r4-agent` (0700 directory, 0600 token file). The agent buffers up to 5000 events on disk when the server is unreachable and resumes.
- Revoking an agent clears its token; the host must enrol again.

## 5. Retention and capacity

- Set retention in Settings. The maintenance scheduler (on by default in `serve`, every 300 seconds) purges events, closed alerts, suppressions, and notifications past retention, expires historical authorisations, and clears expired sessions. Run it manually with **Run maintenance now** in Settings or `POST /api/maintenance/run`. The summary shows how many rows were purged.
- Watch `GET /api/capacity`: status becomes `warning` above 85% disk use.
- Backpressure: 429 on ingest means the queue limit was reached. Events already accepted are stored; rejected batches must be retried by the sender (the agent retries automatically).

## 6. Backups

See `docs/runbooks/backup-restore.md`. Short form: stop the service (or use the SQLite online backup API), copy `nyx4r4.db`, `secret.key`, and `evidence/` to encrypted storage. Test a restore quarterly.

## 7. Verified updates

1. Read the release notes and changelog; check breaking changes and migrations.
2. Back up first (`docs/runbooks/backup-restore.md`).
3. Verify the bundle checksum: `sha256sum -c SHA256SUMS`.
4. Follow `docs/runbooks/upgrade.md`.
5. Check `/api/health`, sign in, verify the audit chain, confirm an alert and a dry-run playbook.

The console shows the update channel as **unconfigured** unless `data/update-channel.json` exists. Signed automatic rollout with health check and rollback is on the roadmap.

## 8. Monitoring checklist

- `/healthz` every 30 s from your monitor.
- `/api/metrics`: `nyx4r4_dropped_total` must stay 0; watch `nyx4r4_queue_depth_total` and `nyx4r4_detection_errors_total`.
- `GET /api/audit/verify` daily; alert if `valid` is false.
- Agent health: Agents view flags agents offline after 15 minutes.
- Disk: `/api/capacity` warning at 85%.
- Review flagged AI calls and shadow AI assets weekly.

## 9. Audit and incident evidence

- Audit log: hash-chained; export with Reports → **Audit trail extract** (JSON includes the chain verification state in the report body).
- Evidence: register the SHA-256 hash and chain-of-custody entry in the case. Keep the artifact itself on encrypted media.
- Cases cannot be closed without a closure reason. Lessons learned field is optional but recommended.

## 10. Housekeeping CLI

```bash
cd /opt/nyx4r4/app/backend
sudo -u nyx4r4 env $(grep -v '^$' /etc/nyx4r4.env | xargs) PYTHONPATH=/opt/nyx4r4/app/backend \
  /opt/nyx4r4/venv/bin/python -m nyx4r4 verify      # audit chain + rule syntax
  ... -m nyx4r4 init                                 # idempotent; shows message if admin exists
  ... -m nyx4r4 seed-demo                            # only in Training with NYX4R4_DEMO_MODE=1
```

## 11. Release gate (for maintainers)

No unresolved critical or high security findings. Medium findings need a mitigation or acceptance note. Every release includes: test summary, security summary, breaking changes, migration notes, known limitations, checksums, SBOM (once automation lands).

## Administration safeguards

Only super administrators can rename a tenant or configure a monitored server backup path. Security administrators can save tenant settings without those privileges. Set retention to a whole number from 1 through 3650 days. The API rejects invalid durations. An invalid multi-field update rolls back the whole change.

Tenant, user, settings, identity and MCP inventory edits commit with their audit entries. Settings history records changed field names. Avoid placing credentials in settings, notes or imported metadata. Existing audit history is preserved. Review access to historical exports and rotate any credentials previously entered into free-text fields. See the [cold archive rules](fusion.md) before shortening retention.
