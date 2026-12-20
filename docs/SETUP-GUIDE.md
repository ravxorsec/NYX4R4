# Installation and setup guide

This guide takes you from a clean Linux host to a working RAVXOR NYXARA
instance with an administrator, MFA, an enrolled agent, and (optional) AI agent
access. It explains every step and the command you can use to verify it.

For design details and every option, see [installation.md](installation.md).
For upgrades and restores, see the [runbooks](runbooks/).

---

Read [Deployment choices](installation.md#deployment-choices) before starting.

## 1. What you need

| Item | Minimum | Notes |
|---|---|---|
| OS | Linux x86_64 or arm64 | Debian/Ubuntu, Fedora/RHEL/Rocky/Alma, Arch, openSUSE/SLES, Alpine |
| CPU / RAM / Disk | 4 cores / 8 GB / 50 GB | Minimal profile. Standard: 8 / 16 GB / 200 GB |
| Python | 3.11 or newer | Installed by the installer when missing |
| Init system | systemd, OpenRC, runit, or SysV | The installer picks the right service file |
| Port | 9999 (default) | Change with `--port`. Training uses loopback. Deployment uses all IPv4 interfaces |
| Network | Optional internet during install | Use `--offline <dir>` with a wheels folder for air-gapped hosts |

No paid service is needed. Online installations check GitHub weekly. To disable scheduled checks set
`NYX4R4_CHECK_UPDATES=0` and restart the service. Offline installs set this automatically.

---

## 2. Install (recommended: one command)

```bash
git clone https://github.com/ravxorsec/NYX4R4.git
cd NYX4R4
sudo ./install.sh --check     # optional: shows the plan and resources, changes nothing
sudo ./install.sh
```

The installer:

1. Checks OS, package manager, init system, CPU, RAM, disk, Python, and port.
2. Installs missing OS packages (python3, venv/pip, openssl, curl, CA certificates, iproute2).
3. Creates the `nyx4r4` system user and the data folder `/var/lib/nyx4r4` (mode 0750).
4. Copies the app to `/opt/nyx4r4/app` and builds a virtual environment in `/opt/nyx4r4/venv`.
5. Installs the pinned Python packages from `requirements.txt`.
6. Creates `secret.key` (mode 0600) and a self-signed TLS certificate for localhost.
7. Writes `/etc/nyx4r4.env` (mode 0640, root:nyx4r4) and initialises the database.
8. Installs and starts the `nyx4r4` service and waits for `/healthz`.
9. Schedules a daily backup at 02:30 (systemd timer or `/etc/cron.d/nyx4r4-backup`).
10. Creates the artifact drop folder `/var/lib/nyx4r4/import`.
11. Prints the console URL and password file path. Protect the terminal during a fresh interactive setup because it also displays the temporary password.

Useful options:

| Option | Effect |
|---|---|
| `--port 8443` | Listen on another port |
| `--lan` | Listen on all interfaces with TLS for remote agents |
| `--profile minimal\|standard\|performance` | Pick a resource profile |
| `--no-tls` | No self-signed certificate. Use only on loopback or behind a TLS proxy |
| `--skip-deps` | Do not install OS packages |
| `--offline <dir>` | Install Python packages from `<dir>/wheels` with no network |
| `--mcp` | Save a read-only MCP credential under `/root` |
| `--check` | Report only; make no changes |

After install, check the service:

```bash
systemctl status nyx4r4                    # systemd: active (running)
curl -k https://127.0.0.1:9999/healthz     # prints: ok
sudo env PYTHONPATH=/opt/nyx4r4/app/backend NYX4R4_DATA=/var/lib/nyx4r4 \
  /opt/nyx4r4/venv/bin/python /opt/nyx4r4/app/tools/doctor.py \
  --url https://127.0.0.1:9999            # all checks should pass
```

`tools/doctor.py` is read-only. It checks Python packages, data folder
permissions, secret key, database, audit chain, rules, playbooks, TLS/BIND rules,
and (with `--url`) live health and API health.

On OpenRC use `rc-service nyx4r4 status`; on SysV `service nyx4r4 status`;
on runit `sv status nyx4r4`.

---

## 3. First login and setup wizard

1. Open `https://localhost:9999` (accept the self-signed certificate for testing).
2. Sign in as `admin@nyx4r4.local` with the one-time password from the initial-admin.txt file identified by the installer.
   It is also in `/var/lib/nyx4r4/initial-admin.txt` (mode 0600).
3. Set a strong password: at least 12 characters with upper case, lower case, and a digit.
   The one-time password file is deleted after this change.
4. Enrol MFA (TOTP) when asked. Save the recovery codes offline. They are shown once.
5. Finish the onboarding wizard: organisation name, site, retention days, notifications.
6. Open **Setup** and confirm all six steps show as done.

Optional demo data (clearly labelled synthetic, never loaded automatically):

```bash
sudo -u nyx4r4 bash -c 'set -a; . /etc/nyx4r4.env; set +a; \
  NYX4R4_DEMO_MODE=1 PYTHONPATH=/opt/nyx4r4/app/backend \
  /opt/nyx4r4/venv/bin/python -m nyx4r4 seed-demo'
```

---

## 4. Verify the installation

```bash
# Audit chain and bundled content
sudo -u nyx4r4 bash -c 'set -a; . /etc/nyx4r4.env; set +a; \
  PYTHONPATH=/opt/nyx4r4/app/backend /opt/nyx4r4/venv/bin/python -m nyx4r4 verify'

# Self-check from outside the service (17 checks, plus health with --url)
python3 tools/doctor.py --url https://127.0.0.1:9999
```

In the console, **Command center** should load, **Detection studio** should list
38 rules, and **SOAR playbooks** should list 13 playbooks.

---

## 5. Send your first events (API key)

1. In the console: **Settings → API keys → Create**, name it `test-sender`.
   Copy the key once. Default scope is `ingest`.
2. Send two test events:

```bash
KEY="nyx_..."   # your key
curl -k -sS -X POST https://127.0.0.1:9999/api/ingest \
  -H "X-API-Key: $KEY" -H 'Content-Type: application/json' \
  -d '{"source":"manual","events":[
        {"event_type":"auth_failure","data":{"username":"alice","hostname":"web-01","src_ip":"203.0.113.9"}},
        {"event_type":"auth_failure","data":{"username":"alice","hostname":"web-01","src_ip":"203.0.113.9"}}
      ]}'
```

Repeat five times to cross the threshold of rule `nyx-1001`, then open **Alert
queue**. The alert shows its risk breakdown, linked events, and ATT&CK mapping.

---

## 6. Import captured tool output (no tool execution)

Paste an export in **Artifact import**, or upload through the API with
`POST /api/artifacts/import` and `tool: "auto"`. NYXARA parses output from 21
tools (nmap, Wireshark, tcpdump, Zeek, Suricata, Snort, OSSEC/Wazuh, Security
Onion, Splunk, ELK, OpenVAS, YARA, ClamAV, MISP, Any.run, Cuckoo, Velociraptor,
Autopsy, Ghidra, Metasploit). It never runs them.

Drop folder: copy a file into `/var/lib/nyx4r4/import`. The scheduler imports it
on the next maintenance pass and moves it to `done/` or `failed/`. From the CLI:

```bash
sudo -u nyx4r4 bash -c 'set -a; . /etc/nyx4r4.env; set +a; \
  PYTHONPATH=/opt/nyx4r4/app/backend /opt/nyx4r4/venv/bin/python -m nyx4r4 \
  import-artifact --file /path/to/scan.xml --tool auto'
```

---

## 7. Enrol the endpoint agent (optional)

Use [signed enrollment](installation.md#deployment-choices) from Agents with agent management permission. The following commands are the manual alternative.

```bash
# 1. In the console: Agents → Create enrolment token. Copy it once.
# 2. On the monitored host (Python 3, standard library only):
python3 agent/nyx4r4_agent.py enroll --url https://nyx4r4.example:9999 --token <ENROLL_TOKEN>
python3 agent/nyx4r4_agent.py run --url https://nyx4r4.example:9999
```

The agent collects process, authentication, file-integrity, and listening-port
events, buffers them on disk, and ships them with its own token. It has no
remote shell and no command channel. It verifies TLS certificates, so use a
trusted certificate or a reverse proxy with a real certificate. For loopback
tests, install with `--no-tls` and use `http://127.0.0.1:9999`.

---

## 8. Connect an AI agent through MCP (optional)

```bash
# Create a read-only or read+write token
sudo -u nyx4r4 bash -c 'set -a; . /etc/nyx4r4.env; set +a; \
  PYTHONPATH=/opt/nyx4r4/app/backend /opt/nyx4r4/venv/bin/python -m nyx4r4 \
  mcp-token --name my-agent --write'
```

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

## 9. Local AI assistant (optional)

The platform works fully without a model. For local AI answers (alert
explanation, case summary, rule draft):

```bash
deploy/setup-ai.sh          # requires a running local Ollama service
```

Then in **AI & MCP → AI runtime**, set the model name (for example
`qwen2.5:3b-instruct`) and test the connection. The default endpoint is
`http://127.0.0.1:11434`. AI output is a suggestion and cannot run actions.

---

## 10. Make it available to your team (TLS and reverse proxy)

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

## 11. Manual install without root (evaluation or development)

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

## 12. Docker (evaluation)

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

## 13. Backups, upgrade, uninstall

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

## 14. Troubleshooting quick checks

| Symptom | Check |
|---|---|
| Service does not start | `journalctl -u nyx4r4 -n 50 --no-pager` and `tools/doctor.py` |
| 403 on create/update requests | The `X-CSRF-Token` header is missing. Reload the page |
| 403 `password change required` | Finish the first-login password change and setup wizard |
| 429 on login or ingest | Rate limit reached. Wait and retry with backoff |
| 422 on artifact import | The content did not match a supported tool format; pick the parser explicitly |
| Cannot reach console remotely | Check binding, TLS, allowlist and host firewall. Training uses loopback by default. |
| Agent enroll fails with certificate error | Use a trusted certificate/proxy, or loopback with `--no-tls` |

More help: [troubleshooting.md](troubleshooting.md).

---

## 15. Post-install security checklist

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
