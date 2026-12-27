# Setup reference

Use the [operator hub](README.md) to install, configure monitoring and investigate alerts. The [installation guide](installation.md) covers platform requirements, TLS and offline operation. Follow the [manual](user-manual.md) for first login and [artifact reference](tool-integrations.md) for imports.

## Connect an AI agent through MCP (optional)

```bash
# Create a read-only token in a single-tenant installation
sudo -u nyx4r4 bash -c 'set -a; . /etc/nyx4r4.env; set +a; \
  PYTHONPATH=/opt/nyx4r4/app/backend /opt/nyx4r4/venv/bin/python -m nyx4r4 \
  mcp-token --name my-agent'
```

On a shared server, add `--tenant <id>` inside the quoted command. Use `--write` only for authorized imports. See [MCP connection settings](mcp.md#5-connect-an-agent).

Endpoint: `POST /mcp` (Streamable HTTP, JSON-RPC 2.0, protocol 2025-06-18).
Auth header: `Authorization: Bearer nyx_...` or `X-API-Key: nyx_...`.
Desktop clients can use the stdio bridge:

```bash
NYX4R4_URL=https://nyx4r4.example:9999 NYX4R4_API_KEY=nyx_... \
  python3 agent/nyx4r4_mcp_stdio.py
```

An `mcp:read` key can read health, stats, alerts, rules, and explanations. An
`mcp:write` key can also import artifacts. MCP keys are refused on ingest
routes. See [mcp.md](mcp.md).

---

## Local AI assistant (optional)

The platform works fully without a model. For local AI answers (alert
explanation, case summary, rule draft):

```bash
deploy/setup-ai.sh          # requires a running local Ollama service
```

Then in **AI & MCP → AI runtime**, set the model name (for example
`qwen2.5:3b-instruct`) and test the connection. The default endpoint is
`http://127.0.0.1:11434`. AI output is a suggestion and cannot run actions.

---

## Make it available to your team (TLS and reverse proxy)

Choose `--loopback` for this proxy configuration. For remote access, put a TLS reverse
proxy in front of it and keep port 9999 closed on the network interface.

```bash
sudo cp deploy/nginx.conf.example /etc/nginx/sites-available/nyx4r4.conf
# Edit server_name and certificate paths, then enable the site and reload nginx.
```

For a public bind without a proxy, set `NYX4R4_ALLOW_PUBLIC_BIND=1` and configure
`NYX4R4_TLS_CERT` and `NYX4R4_TLS_KEY` in `/etc/nyx4r4.env`. Never expose plain
HTTP on a public interface. See `docs/runbooks/hardening.md`.

---

## Manual install without root (evaluation or development)

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
export PYTHONPATH=backend NYX4R4_DATA="$PWD/data"
.venv/bin/python -m nyx4r4 init          # check the initial-admin.txt file
.venv/bin/python -m nyx4r4 serve         # http://127.0.0.1:9999
```

Other CLI commands: `seed-demo`, `verify`, `backup`, `mcp-token`,
`import-artifact`. `make test`, `make doctor`, `make backup`,
`make import FILE=scan.xml TOOL=auto` are shortcuts.

---

## Docker (evaluation)

```bash
docker compose up --build
# console: http://127.0.0.1:9999  (reads data from the nyx4r4-data volume)
```

The Docker file sets `NYX4R4_ALLOW_PUBLIC_BIND=1` because the container binds
`0.0.0.0` inside its own network namespace; compose publishes it on
`127.0.0.1` only. The container runs as a non-root user with a read-only root
filesystem. No TLS is configured inside the container: use a TLS proxy for
anything other than local evaluation.

---

## Backups, upgrade, uninstall

- **Backups**: daily at 02:30 into `/var/lib/nyx4r4/backups`, newest 14 kept, mode
  0600. Manual: **Settings → Backups** or
  `sudo -u nyx4r4 ... python -m nyx4r4 backup`. The archive contains tenant data
  and `secret.key`; encrypt it before copying it off the host.
- **Restore**: see [runbooks/backup-restore.md](runbooks/backup-restore.md).
- **Upgrade**: pull the new code (or verified bundle), run `sudo ./install.sh`
  again. Data and `secret.key` are kept. See [runbooks/upgrade.md](runbooks/upgrade.md).
- **Uninstall**: `sudo ./uninstall.sh` (keeps data unless you pass the purge
  option shown by the script). See the script header for exact options.

---

## Troubleshooting quick checks

| Symptom | Check |
|---|---|
| Service does not start | `journalctl -u nyx4r4 -n 50 --no-pager` and `tools/doctor.py` |
| 403 on create/update requests | The `X-CSRF-Token` header is missing. Reload the page |
| 403 `password change required` | Finish the first-login password change and setup wizard |
| 429 on login or ingest | Rate limit reached. Wait and retry with backoff |
| 429 on artifact import | Wait one minute. Split the export if its event count exceeds the [shared budget](enterprise.md). |
| 422 on artifact import | Check the UTF-8 size and format. Pick a parser explicitly if Auto could not identify it. |
| Cannot reach console remotely | Check binding, TLS, allowlist and host firewall. Training uses loopback by default. |
| Agent enroll fails with certificate error | Use a trusted certificate/proxy, or loopback with `--no-tls` |

More help: [troubleshooting.md](troubleshooting.md).

---

## Post-install security checklist

1. Change the one-time password and enrol MFA.
2. Confirm the console is reachable only through loopback or a TLS proxy.
3. Create one named account per person with the smallest role that works.
4. Keep one break-glass super admin; do not share accounts.
5. Create separate ingest keys per sender; revoke keys you no longer use.
6. Run `GET /api/audit/verify` (or **Audit → Verify**) on a schedule.
7. Copy encrypted backups off the host and test a restore.
8. Review the threat model in [threat-model.md](threat-model.md).
9. Use synthetic examples for [local validation](detection-validation.md).
10. Apply updates from this repository's releases only; check release notes first.
