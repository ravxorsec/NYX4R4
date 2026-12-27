# Installation guide

> For a step-by-step walkthrough from a clean host to a working instance, see [SETUP-GUIDE.md](SETUP-GUIDE.md). This page is the full installation reference.

## 1. Requirements

| Profile | CPU | RAM | Disk | Notes |
|---|---|---|---|---|
| Minimal | 4 cores | 8 GB | 50 GB | Single node, SQLite, default retention 90 days |
| Standard | 8 cores | 16 GB | 200 GB | Same process; higher retention and ingest rate |
| Performance | 16+ cores | 32+ GB | 500 GB | Size for local models after measurement |

- Linux on x86_64 or arm64: Debian/Ubuntu (apt), Fedora/RHEL/Rocky/Alma (dnf or yum), Arch/Manjaro (pacman), openSUSE/SLES (zypper), Alpine (apk). Other distributions work if you install the packages yourself and pass `--skip-deps`.
- Init system: systemd, OpenRC, runit, or SysV. The installer picks the right service script.
- Python 3.11 or newer, the venv module, `openssl` for TLS. The service setup also requires runuser or su. The installer installs these OS packages when they are missing.
- Port 9999 by default (change with `--port`).
- No paid account and no outbound internet access is needed after installation.

## 2. One-command installation (Linux)

```bash
git clone https://github.com/ravxorsec/NYX4R4.git && cd NYX4R4
sudo ./install.sh --check     # optional: report only, changes nothing
sudo ./install.sh
```

Options: `--port 8443`, `--profile minimal|standard|performance`, `--offline <bundle-dir>`,
`--no-tls` (loopback), `--skip-deps`, `--mcp`, `--no-ai`, `--loopback`, `--lan`, `--check`.

What the installer does and explains before it starts:

1. Detects OS, package manager, init system, architecture, CPU, RAM, free disk, Python, and port availability. Selects a profile and warns when resources are below the profile.
2. Installs missing OS packages with the detected package manager (python3, venv/pip, openssl, curl, CA certificates, iproute2).
3. Creates the `nyx4r4` system user and `/var/lib/nyx4r4` (0750).
4. Copies the application to `/opt/nyx4r4/app` and builds a virtual environment in `/opt/nyx4r4/venv`.
5. Installs the pinned requirements from `requirements.txt` (offline mode installs from `wheels/`). The MCP bridge and the endpoint agent need only the standard library.
6. Creates `secret.key` (0600) and, unless `--no-tls`, a self-signed certificate for localhost and the detected LAN IP.
7. Writes `/etc/nyx4r4.env` (0640), initialises the database, and loads 265 rules and 113 playbooks (44 workflow families).
8. Installs and starts the `nyx4r4` service with systemd, OpenRC, runit, or SysV; waits for `/healthz`; and prints the URL and one-time password file path.
9. Interactive setup recommends a local model from CPU, RAM and free disk. Select low, medium or high with --ai-tier. NYX4R4_LLM_MODEL overrides the model. Missing resources or a failed pull leave deterministic analysis available. Use --no-ai or --offline to skip provisioning.
10. Schedules a daily backup at 02:30 (systemd timer, or `/etc/cron.d/nyx4r4-backup` when cron exists). Old archives are pruned to `NYX4R4_BACKUP_KEEP` (default 14).
11. Creates the artifact drop folder `${DATA_DIR}/import`. On a single-tenant instance, a supported regular file copied there is auto-detected and imported by the scheduler.
12. With `--mcp`, saves a read-only MCP key under `/root`.

### Distribution matrix

| Family | Package manager | Init (typical) | OS packages installed |
|---|---|---|---|
| Debian, Ubuntu, Mint | apt | systemd | python3, python3-venv, python3-pip, openssl, curl, ca-certificates, iproute2 |
| Fedora, RHEL, Rocky, Alma | dnf or yum | systemd | python3, python3-pip, openssl, curl, ca-certificates, iproute, util-linux |
| Arch, Manjaro, EndeavourOS | pacman | systemd (OpenRC on Artix) | python, python-pip, openssl, curl, ca-certificates, iproute2 |
| openSUSE, SLES | zypper | systemd | python3, python3-pip, openssl, curl, ca-certificates, iproute2 |
| Alpine | apk | OpenRC | python3, py3-pip, openssl, curl, ca-certificates, iproute2 |
| Void, Devuan (runit) | xbps / apt | runit or SysV | install Python 3.11+, venv, openssl first, then `--skip-deps` |

Notes for specific systems:

- **Alpine**: install Bash before running the installer. The installer creates a dedicated service user and group; the service uses OpenRC (`deploy/nyx4r4.openrc`). `runuser` may be absent, so the scripts fall back to `su -s /bin/sh`.
- **OpenRC (Gentoo, Artix)**: `rc-update add nyx4r4 default` and `rc-service nyx4r4 start` are done by the installer.
- **runit (Void)**: the installer writes `/etc/sv/nyx4r4/run` and links it into the active service directory.
- **SysV only**: `deploy/nyx4r4.initd` is installed to `/etc/init.d/nyx4r4`.
- **No systemd**: backups use `/etc/cron.d/nyx4r4-backup` when `/etc/cron.d` exists. Without cron, run `python -m nyx4r4 backup` from your own timer.

### Expected result

`https://localhost:9999` (or `http://` with `--no-tls`) shows the sign-in screen. `data/initial-admin.txt` contains the one-time password for `admin@nyx4r4.local`. The file is deleted after the first password change.

### Common mistakes

- Running as a non-root user: use `sudo`, or the manual flow below.
- Port already used: the installer stops and tells you. Pick another with `--port`.
- Browsing to `http://` while TLS is on: use `https://` and accept the self-signed warning only on localhost.
- Using a distribution Python older than 3.11: install a newer Python first.

## 3. Manual flow (no root, evaluation)

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements.txt
export PYTHONPATH=backend NYX4R4_DATA="$PWD/data"
.venv/bin/python -m nyx4r4 init
.venv/bin/python -m nyx4r4 serve --host 127.0.0.1 --port 9999
```

Run these commands from the repository root. For a separate synthetic lab, use the following **instead** after installing dependencies. Keep the lab directory separate from operational data. Run the seed command once.

```bash
export PYTHONPATH=backend NYX4R4_DATA="$HOME/.local/share/nyx4r4-training"
export NYX4R4_DEPLOYMENT=training NYX4R4_DEMO_MODE=1
.venv/bin/python -m nyx4r4 init
.venv/bin/python -m nyx4r4 seed-demo
.venv/bin/python -m nyx4r4 serve --host 127.0.0.1 --port 9999
```

For diagnostics in a second terminal, start at the repository root and export the same data path as the running server. For the lab, change `$PWD/data` to `$HOME/.local/share/nyx4r4-training`.

```bash
export PYTHONPATH=backend NYX4R4_DATA="$PWD/data"
.venv/bin/python tools/doctor.py --url http://127.0.0.1:9999
```

The following command creates a read-only MCP token for the selected data directory. Keep the output private. Add `--write` only for authorized artifact imports. On shared installations pass `--tenant <id>` to `mcp-token`, `import-artifact` and the Training-only `seed-demo`. Use an active tenant ID. Run the CLI with the service environment to pick up its TLS and port settings.

```bash
.venv/bin/python -m nyx4r4 mcp-token --name my-agent
```

## 4. Docker and Windows

Docker Compose (Linux with Docker access):

```bash
docker compose up -d --build
```

Notes:

- The container names and volumes are in `docker-compose.yml`. The port is published on `127.0.0.1:9999` only.
- The Dockerfile binds inside the container (`0.0.0.0`), so `NYX4R4_ALLOW_PUBLIC_BIND=1` is set there (fixed in 1.0.0; earlier images refused to start). Do not expose the port to a public network without a TLS proxy.
- Backups inside the container: `docker compose exec nyx4r4 sh -c 'PYTHONPATH=/app/backend python -m nyx4r4 backup'`. The archive lands in the `/data` volume.
- Read the first-login password inside the container at `/data/initial-admin.txt`.
- Docker requires socket permission for your user or `sudo`. This environment did not grant Docker access during the test run, so the Compose path is provided but not verified in the verification report.

**Windows:** use WSL2 with an Ubuntu distribution and follow the Linux flow. Or run Docker Desktop and `docker compose up`. Telemetry coverage on Windows is reduced: the Python agent is Linux-first. Windows-specific collectors (registry, ETW, Windows event log) are on the roadmap. Do not expect Windows API visibility from this build.

## 5. Air-gapped installation

Build from a clean checkout on a connected Linux machine matching the target CPU architecture, Python major and minor version, and libc. Keep runtime data outside the source tree. Inspect the file list before distributing a bundle, especially when building from an extracted source archive without a Git index.

```bash
bash deploy/make_offline_bundle.sh dist/nyx4r4-offline
cd dist
tar tzf nyx4r4-offline.tar.gz
sha256sum nyx4r4-offline.tar.gz
```

Copy the archive to the target and compare its digest with the build output obtained through a trusted channel **before** extracting it. In a fresh directory run the following commands.

```bash
sha256sum nyx4r4-offline.tar.gz
# Stop if the digest differs.
tar xzf nyx4r4-offline.tar.gz
cd nyx4r4-offline
sha256sum -c SHA256SUMS && sudo ./install.sh --offline "$PWD" --loopback
```

Offline installation disables the weekly GitHub check. Keep optional remote integrations disabled for isolated operation. Update bundles use the same pattern (see `docs/runbooks/upgrade.md`).

## 6. TLS

- Automatic: installer creates a self-signed certificate for localhost. Browsers warn until you trust it or replace it.
- Production: put a real certificate on the host and set `NYX4R4_TLS_CERT` and `NYX4R4_TLS_KEY` in `/etc/nyx4r4.env`, then restart the service. Or run the console on loopback and terminate TLS in nginx (`deploy/nginx.conf.example`).
- HSTS is sent only when TLS is configured.

## 7. First start checklist

1. Open the console and sign in with the one-time password.
2. Set a password of at least 12 characters with upper, lower, and a digit.
3. Enrol TOTP MFA and store the recovery codes offline.
4. Confirm organization and site in the onboarding wizard.
5. Create an API key (Settings) or an agent enrollment token (Agents) and send a test event.
6. Confirm the alert appears, open it, and read the risk breakdown.
7. Set retention and confirm the audit chain verifies.

## 8. Uninstall

```bash
sudo ./uninstall.sh          # removes the app and service; keeps /var/lib/nyx4r4 (evidence, audit, backups)
sudo ./uninstall.sh --purge  # also deletes /var/lib/nyx4r4 and the service user
```

## Install from GitHub

```bash
sudo bash deploy/install-from-github.sh
```

The helper clones `https://github.com/ravxorsec/NYX4R4.git` to `/opt/nyx4r4/src` and runs
`install.sh`. Pass installer flags after the command, for example `--check`, `--no-ai`, or
`--loopback`. You can also clone the repository yourself and run `sudo ./install.sh`.

## Update (optional, SHA256 checked)

Run `sudo ./install.sh --update` or `python3 tools/update.py`. The tool shows the latest GitHub
release and asks for the SHA256 value shown on the release page. It downloads the source archive,
hashes it, compares the hash with your input and with the release `SHA256SUMS`, and applies the
files only when the hashes match. A mismatch stops the update. Data, database, and certificates in
the data folder are not changed. Restart the service after an update.

Online installs check GitHub for a newer release at most once every seven days. Set `NYX4R4_CHECK_UPDATES=0` in the service environment and restart to disable automatic checks. Check the
result in **Defense & zero trust → Updates** or with `python3 -m nyx4r4 update-check`.

## Deployment choices

Choose Training/Learning for a local evaluation. Run `sudo ./install.sh --training --modules core` for a loopback lab. Seed synthetic events only in an isolated lab. Use `--lan` to override binding.

Deployment defaults to in-house with TLS on all IPv4 interfaces. Restrict the host firewall and console allowlist to trusted clients before exposing the service. Choose `--loopback` for a local reverse proxy. Use `--deployment managed-soc`, `hybrid`, `in-house`, `cloud` or `air-gapped`. The connected profiles share a listener. They do not provision VPNs or cloud infrastructure. Air-gapped requires `--offline DIR` with compatible wheels. Enforce disconnected operation with network policy.

Choose `--modules all`, `core` or a comma-separated subset of `ai,business,honeypot`. These are runtime gates for model assistance, business webhooks and the decoy service. Code remains installed. To change the selection later, edit `NYX4R4_MODULES` in `/etc/nyx4r4.env`, review `NYX4R4_AI_DISABLED`, provision any missing model and restart the service. AI setup is best effort. Use `--no-ai` to skip it. On a fresh interactive install protect the terminal when the password appears. Quiet or redirected sessions should use the password file.

### Verify an agent installer

Open Agents with agent management permission. Confirm the destination and choose the host platform. Use Custom to narrow collection, set tags or change addressing. The generated script carries a single-use credential. Transfer it privately. Windows uses elevated PowerShell. Regenerate scripts created before 1.5.0. Leave hostname blank for the destination machine name. Use a fresh script for each machine, even over USB. Install machine-wide Python 3.11–3.14 first on disconnected hosts. On connected hosts the installer can request Python 3.12 through winget. Native signed Windows executables are unavailable.

On the trusted server, fingerprint the public key using `openssl pkey -in /var/lib/nyx4r4/.installer-keys/installer.pem -pubout | sha256sum`. Compare against the downloaded public key hash through an independent channel. On a verification host with OpenSSL, substitute the actual filenames below. Stop on any mismatch.

```sh
sha256sum FILE.pub.pem
openssl base64 -d -A -in FILE.sig.b64 -out FILE.sig
openssl dgst -sha256 -verify FILE.pub.pem -signature FILE.sig FILE
```

After verification run the script on the intended host, check its first heartbeat in Agents and delete the credential-bearing download.

## Optional local provisioning

The [Terraform module](../deploy/terraform/main.tf) is an experimental first-install wrapper. Review the checkout before use. On a new Linux host with Terraform 1.4 or later and the required privileges, run terraform init, plan and apply in deploy/terraform. It invokes install.sh locally with in-house, loopback, TLS, no model and the minimal profile by default. It refuses an existing default database. The normal protected initial credential file is required. The module does not upgrade, uninstall, detect host drift or apply later profile changes. Only installer preflight has been checked here.

For PostgreSQL staging, use tools/stage_tenant.py TENANT DIRECTORY --snapshot PATH on a restored SQLite database. Use a new private directory. Set PGDATABASE and standard libpq connection settings for an empty restricted scratch database. Run python tools/postgres_stage.py TENANT DIRECTORY. Compare the returned counts with manifest.json, treating absent groups as empty. The transaction creates nyx_review.inventory holding assets, events, incidents and alerts as JSONB. Existing schemas cause the load to fail. Do not change the live application connection. This is an export for inspection only. Use the original snapshot for recovery.
