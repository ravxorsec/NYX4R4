# Verification report — NYX4R4 historical baseline

See [the NYXARA development review](production-review.md) for the current scope.
Date: 2026-12-18. This report lists what was **checked**, how, and what was **not** checked.
If a behaviour is not listed here, do not assume it was verified.

Note: v1.0.0 is the first public release under RAVXOR. The latest checks apply to the local working copy. Older entries in section 3 keep their original dates as historical records of pre-release builds.

## 1. Automated tests

Command: `.venv/bin/python -m pytest tests -q` (from the repository root).

The local review covered **194 tests** across eleven modules on Python 3.14.10. One Starlette test-client warning remains about the future removal of httpx support. New regression coverage includes local-only review, independent action permissions, malformed run requests, inactive alerts, address exclusions, expired blocks, tenant-specific IP checks and model transport restrictions.

The working branch adds 20 syslog tests in `tests/test_syslog.py`. Loopback tests with a disposable database covered UDP and TCP, malformed and oversized frames, source mapping, queue limits, audit records and shutdown. Four CLI start and stop cycles included two with an offline environment. These checks exclude production network and sustained load testing.

The console workflow tests cover single-use recovery codes across both login routes, transaction rollback, invalidated challenges, malformed codes, revoked streams and 45 simultaneous alerts across multiple pages. Chromium checks also exercised password change after reload, organization setup, API key creation, user creation and reset, playbook preview, MFA enrolment, recovery login, rejection of a reused code and subsequent authenticator login.

The 28 installed Python package versions passed the dependency compatibility check. PyPI returned no active advisories for those versions on 2026-12-18. This check cannot identify undisclosed issues or establish that the application is free of vulnerabilities.

Coverage of the suite:

| Area | Tests |
|---|---|
| Auth, forced password change, CSRF, RBAC basics | `tests/test_platform.py` |
| Ingest, normalisation, detection, risk, dedup, suppression, multi-tenant isolation | `tests/test_platform.py` |
| Playbooks, approval gate, self-approval block, dry run | `tests/test_platform.py` |
| Guardrail, MCP registry, DLP, purple coverage and plan, reports, audit chain | `tests/test_platform.py` |
| Behavior analytics: new source IP, off-hours, dormant account, multi-host fan-out, rare process, event-rate spike, per-tenant disable | `tests/test_features.py` |
| Maintenance purge, backups (create/list/download/RBAC), sessions, CSV exports, intel import | `tests/test_features.py` |
| Original tool parsers (nmap, tcpdump, Zeek, Suricata, Ghidra, Metasploit) and artifact endpoint | `tests/test_features.py` |
| AI runtime: status, deterministic fallback, model validation, rule-draft fallback | `tests/test_features.py` |
| **MCP**: auth and scope rejection, initialize/protocol negotiation, tools/list, ping, notifications (202), read tools, write scope, audit + `ai_calls` trail, token routes and RBAC, `nyx4r4_get_alert`, CLI `mcp-token` and `backup` | `tests/test_mcp.py` |
| **New parsers** (14): Wireshark text/CSV, Snort fast/JSON, OSSEC text/JSON, Security Onion CSV, Splunk JSON/CSV, ELK nested ECS/NDJSON, OpenVAS XML/CSV, YARA, ClamAV, Any.run JSON/text, Cuckoo JSON, MISP parse + indicator import, Velociraptor, Autopsy | `tests/test_tool_parsers.py` |
| **New rules** `nyx-1023` to `nyx-1026` fire from artifact import; Snort priority 1 fires `nyx-1020`; MISP indicator raises the threat-intel risk factor | `tests/test_tool_parsers.py` |
| **Automatic detection**: `detect_tool()` returns the right parser for all 21 formats and empty for unstructured text; list and NDJSON shapes (MISP list, Velociraptor rows); API default `auto` and 422 on unknown; MCP import without `tool`; drop folder import, move to `done/`/`failed/`, result/error files, audit events; CLI `import-artifact` | `tests/test_tool_parsers.py`, `tests/test_mcp.py` |
| **Key scopes**: an MCP-only key gets 403 on `/api/ingest`; a default `ingest` key still ingests; the MCP key still works on `/mcp` | `tests/test_mcp.py` |
| **Security audit fixes**: hunt rejects SQL injection in field names; a security admin cannot change, reset, or promote to super admin; a super admin cannot change their own role; evidence needs a same-tenant case; CSV export escapes formula cells; rule publish needs positive and negative tests; bad input returns 422, not 500; setup state does not leak the data path | `tests/test_security_audit.py` |
| **Second audit round**: malformed ingest events and AI call payloads are accepted without 500; malformed rule selections, thresholds, and suppression match objects are rejected; SOAR report kind cannot escape the reports folder; backup and report files are mode 0600 | `tests/test_security_audit.py` |
| **Third audit round**: the same email in two tenants logs into the right account; system and capacity counts are tenant-scoped; odd JSON types on case, task, evidence, agent, AI-asset, MCP, red-authorisation, indicator, suppression, and guardrail fields return 200 or 422 (never 500); playbook step ids, params, and rule confidence are validated | `tests/test_security_audit.py` |
| **Fourth audit round**: `1 of sel*` / `all of them` conditions parse; non-string conditions, bad regexes, non-list `attack`, and non-text selection keys return 422; `approved`/`dry_run`/`allowed` need real booleans; a list or object role returns 422; enrollment token is consumed atomically; SOAR parameters and playbook version survive approval; heartbeat reports isolation state; an analyst can disable their own MFA with a valid code | `tests/test_security_audit.py` |
| **Fifth audit round**: deception token list returns 200 with canary URLs and delete is audited; MCP token `write` and rule `publish` need real booleans; a wrong MFA code does not burn the challenge and replay fails; a changed playbook blocks stale approval; an approved run passes `incident_id` to later steps; `nmap` artifact alias works and content over 2 MB is rejected; indicator `expires_at` is validated and normalised; the agent writes state to its configured directory with mode 0600 | `tests/test_security_audit.py` |
| **Sixth audit round**: malformed Suricata and ELK records import without 500; indicator CSV with extra columns imports; direct indicator and suppression `expires_at` validates; re-enrolling a hostname keeps one asset; ingest verifies `X-Nyx4r4-Signature` and rejects a bad signature with 401 | `tests/test_security_audit.py` |
| **Seventh audit round**: LAN access off denies non-loopback clients; malformed flow numbers (`NaN`, `Infinity`, huge strings) never return 500; installer rejects unknown platform before token creation; DLP `enabled` needs a real boolean; tenant/admin settings validate `ueba_enabled`, `ai_proactive_hunting`, `notifications`, `cold_backup_dir` and non-object settings return 422; threat-intel URLs block private IPs, private DNS answers and private redirects, and sync sends the stored API key header; honeypot accepts urlencoded form posts and limits hits per source IP; AI report summaries use the supplied report context; report table cells strip newlines and escape pipes | `tests/test_v1_features.py` |
| **v1 features**: network settings/CIDR/allowlist, public network info, installer bundles and single-use/host-bound enrollment, onboarding report, public honeypot route + simulation alert, flow analysis (beacon, scan, DNS tunnel, exfil), DLP host policies and file-type scan, TI air-gap defaults and URL validation, AI hunt and playbook generation fallbacks, alert Take Action, tenant update and telemetry, new roles, new report kinds | `tests/test_v1_features.py` |
| **Defense update**: honeypot scenarios and geo fields, real-hit auto block and case open, zero-trust decisions and alerts, asset inventory types and guides, OSI layer counts, IDS/IPS detect and block, email threat detection and sender blocking, payment/ERP integrations and webhook auth, OSINT social check, breach import, dark web check, employee exposure report, CA download, SHA256 update check and weekly status, Bangladesh Bank framework mapping | `tests/test_defense_features.py` |
| **Local AI automation**: default detect mode records decisions without side effects; protect mode blocks source IPs and domains, isolates hosts, disables identities, and opens linked cases; forced re-run is idempotent; non-loopback endpoint is skipped when local_only is on; threshold ignores low alerts; config validation returns 422; optional model text is advisory; edge-case audit fixes | `tests/test_ai_automation.py`, `tests/test_defense_features.py` |

Note: AI tests run without a model configured. They verify the deterministic
fallback and validation. Real-model calls were checked manually in 0.2.0 (section 3).

### Additional regression coverage

`tests/test_release_safety.py` covers first-run password changes, session revocation, tenant administrator restrictions, network configuration, installer preflight, archive integrity, update checksums, CLI address overrides, backup counts, and website metadata. Account setup and installer defaults changed in this working tree. The existing published v1.0.0 assets predate this review.

## 2. Static checks

| Check | Command | Result |
|---|---|---|
| Rules, playbooks, doc links, required files | `.venv/bin/python tools/validate_content.py` | PASS — 37 rules, 6 playbooks, 66 links, 29 required files, 0 warnings |
| Frontend syntax | `for f in frontend/*.js; do node --check "$f" || exit 1; done` | OK |
| Shell syntax | `for f in *.sh deploy/*.sh deploy/nyx4r4.openrc; do bash -n "$f" || exit 1; done`, `sh -n deploy/nyx4r4.initd` | OK |
| Python compile | `.venv/bin/python -m compileall -q backend tools agent` | OK |
| Installer preflight | `./install.sh --check` | OK — detected `Omarchy`, package manager `pacman`, init `systemd`, Python 3.14 |
| Email constraint | case-insensitive grep for the office-mail domain in tracked files | no matches |

## 3. Live checks (local server; development builds, current code = v1.0.0)

Earlier run for **v1.0.0** on 2026-12-18: 146 pytest tests passed (134 existing + 7 defense/OSINT tests + 5 AI automation tests); `tools/validate_content.py` PASS (37 rules, 0 errors, 0 warnings); Python compileall, `node --check` on all 5 frontend files, shell syntax, and `./install.sh --check` passed. Outside that earlier run: live browser UI review, live LAN bind, Ollama install/model pull, Windows PowerShell installer execution, external TI provider sync, raw packet capture, real GitHub update download, social provider API calls, HIBP live lookup. The older live checks below (browser, agent, MCP stdio) were run against pre-release builds and were not repeated for this release.

Re-run for v1.0.6 on 2026-12-17 (pytest + API-level checks, no schema change): malformed Suricata lines (`null`, `[]`, `[1,2,3]`) and an ELK row with a non-object `_source` now import with 200; an indicator CSV row with extra columns imports with 200; a valid agent HMAC signature ingests and a bad signature returns 401; direct indicator and suppression `expires_at` validation returns 422 on bad text; re-enrolling the same hostname leaves one asset row. A route sweep of all GET routes without a session showed only expected public endpoints (`/api/health`, `/api/metrics`, `/api/setup/state`) and validation 422s. A payload fuzz of 44 write endpoints found 0 server 500s after these fixes. Live browser, agent, and MCP checks were not re-run for this small patch.

Re-run for v1.0.5 on 2026-12-17 (127.0.0.1:9994, data dir `/tmp/nyx-v105/data`, no TLS): `GET /healthz` = `ok`; `GET /api/health` = version `1.0.5`, database `true`, 8 MCP tools; `GET /api/deception/tokens` = 200; `POST /api/mcp/token` with `write: "false"` = 422.

Live checks added in v1.0.5:

| Check | Result |
|---|---|
| Console in headless Chromium (all 23 pages, 1440×1000, real session cookie) | Every page rendered; 0 console errors and 0 failed HTTP responses after the deception fix. The deception view showed 500 before the fix and 200 after it. Screenshots were inspected for Command center and Detection studio only. |
| Endpoint agent against the live server | `enroll` consumed a one-time token; `run --once` shipped events (process, network, auth) and `heartbeat` returned 200; `seen.json`, `buffer.jsonl`, and `state.json` were mode 0600 in the configured state dir; `status` shows the state dir. |
| MCP stdio bridge (`agent/nyx4r4_mcp_stdio.py`) with a raw JSON-RPC pipe | `--check` = OK v1.0.5; `initialize`, `notifications/initialized` (no reply), `tools/list`, `tools/call` for health, search alerts, and `nyx4r4_import_artifact` with `tool: "nmap"` worked; invalid JSON got error -32700. Not tested with a GUI MCP client (Claude Desktop, Cursor). |
| systemd unit syntax | `systemd-analyze verify` on a copy of `deploy/nyx4r4.service` with paths replaced: only the missing target binary was reported; no unit errors. The unit was not started (no root access). |

Re-run for v1.0.4 on 2026-12-17 (127.0.0.1:9994, fresh data dir, no TLS): `GET /healthz` = `ok`; `GET /api/health` = version `1.0.4`, database `true`, 8 MCP tools, audit chain probe `ok`; `GET /api/setup/state` returns only `initial_password_file: initial-admin.txt`; `GET /deception/nope` = 404. The schema migration from version 4 to 5 was checked on a database with the old `runs` table: `params_json` was added and the schema version became 5. The table below is from the original v1.0.0 run.

Server: `NYX4R4_DATA=/tmp/nyx-v1 python -m nyx4r4 serve --host 127.0.0.1 --port 9997`
(no TLS for the test; loopback only). Database initialised with `python -m nyx4r4 init`.
Token created with `python -m nyx4r4 mcp-token --name live-agent --write`.

| Check | Result |
|---|---|
| `GET /healthz` | `ok` |
| `POST /mcp` initialize (2025-06-18) with bearer key | returned `serverInfo.version = 1.0.0`, protocol `2025-06-18`, tools capability |
| `POST /mcp` tools/list | 8 tools: health, stats, search_alerts, get_alert, list_rules, explain_alert, list_artifact_tools, import_artifact |
| `POST /mcp` tools/call `nyx4r4_health` | `isError: false`, `status: ok` |
| `POST /mcp` tools/call `nyx4r4_import_artifact` (nmap XML, target `mcp-live`) | `ingested: 1`, 1 alert id, `executes_tools: false` |
| `POST /mcp` tools/call `nyx4r4_import_artifact` with content only (no `tool`) | auto-detected `nmap_xml`, `ingested: 1` |
| Drop folder: file copied to `/tmp/nyx-v1b/import`, `run_maintenance()` | imported, moved to `done/` with `.result.json` |
| CLI `python -m nyx4r4 import-artifact --file <clamav output>` | auto-detected `clamav`, alert `nyx-1024` created, exit 0 |
| `agent/nyx4r4_mcp_stdio.py` over stdio (initialize, notification, `nyx4r4_stats`) | replies on stdout; notification produced no line; stats JSON returned |
| `tools/doctor.py --url http://127.0.0.1:9997` | 19/19 PASS (TLS check passes with a loopback note when TLS is off; it fails only on a non-loopback bind) |
| `python -m nyx4r4 backup` | wrote `nyx4r4-backup-20261215T032904Z.zip` (19 KB), SHA-256 printed, `pruned: []` |
| Audit chain after MCP calls | valid; `mcp.tool.call` events present |

### Installation, recovery and update checks

- The updater ran in dry-run mode against the official v1.0.0 source tarball. The locally supplied SHA-256 and release manifest matched. No installed files were changed by this check.
- An offline bundle for CPython 3.14 on x86-64 Linux installed dependencies from local wheels with the package index disabled. Dependency checks and 17 platform diagnostics passed.
- A temporary database was backed up, restored into an isolated directory and checked using the file manifest and SQLite integrity check. The secret required mode 0600 after general ZIP extraction. All 17 diagnostics passed after setting that mode.
- Rootless Podman built the Dockerfile and started a read-only, network-isolated container as the service user. The application health endpoint and detection checks passed. Docker-format metadata preserved the image health check, which also passed. Compose configuration validated. This was a smoke test during development, not an installation on the host.

## 4. Browser checks

Headless Chromium visited the first-run screen and 28 console views against a disposable loopback server. The browser test checked for uncaught page errors, view failure messages and horizontal overflow at widths of 320, 390, 768, 1024 and 1366 pixels. The local website preview was checked from 320 to 1440 pixels for page width, image loading, internal links, and installation navigation. It also saved an informational severity threshold, verified persistence after reloading, and ran the policy in detect mode. These checks cover navigation and the selected workflow. Other buttons, including the MCP token dialogs, still need separate interaction tests.

The local CLI check initialized a temporary database, verified the rules, created a test MCP token, and ingested a sample antivirus report that generated an alert. All 17 doctor checks passed. Installer preflight warned about disk capacity (about 7 GB free).

## 5. Not built / not verified (honest limits)

- **Full root `install.sh` was not run** (it would install a system-wide service
  on this workstation). Checked: `--check`, shell syntax, and the individual
  steps (init, token create, backup, health check code path). The package
  manager branches (apt, dnf, yum, pacman, zypper, apk) and init branches
  (OpenRC, runit, SysV) were written but **not executed** on real hosts of each
  family.
- **Docker Engine** was unavailable to the current user. Container smoke testing used rootless Podman. Deployment under Docker Compose remains unverified.
- **The stdio bridge was tested with a local Python pipe**, not inside Claude
  Desktop, Cursor, or another specific MCP client.
- **MCP OAuth 2.1 is not implemented.** Scoped API keys only. `GET /mcp` returns
  a server description, not an SSE stream. No MCP resources or prompts.
- **Third-party MCP servers** remain a policy registry (`/api/ai/mcp`); NYXARA
  does not proxy their calls.
- **No live connectors** to Splunk, ELK, Security Onion, MISP, Any.run, Cuckoo,
  Velociraptor, OpenVAS, Suricata, Snort, OSSEC, or ClamAV. Each is an import
  parser. One example per format is tested; real exports vary by version, so
  read the `notes` field on the first import.
- **No tool execution.** NYXARA never runs nmap, tcpdump, Wireshark, YARA,
  ClamAV, OpenVAS, Metasploit, or a shell command.
- **No active exploitation.** Red mode ships disabled and implements no
  exploitation.
- **Rule-draft quality depends on the model.** Validation blocks bad drafts; it
  does not fix them.
- **Real-model AI was tested in 0.2.0** on one machine with `qwen2.5-coder:3b`.
  It was not re-tested in this cycle.
- **Cloud/SaaS connectors, notifications, MISP/STIX-TAXII sync,
  vulnerability scanning, CSPM/CWPP** are not built.
- **Root install (`install.sh`), and a live systemd/OpenRC/runit/SysV service were not run**. Installer checks were performed without changing host services.

## 6. Git

Repository: https://github.com/ravxorsec/NYX4R4 (public), branch `main`, tag `v1.0.0` (first public release). Internal development tags were removed at the rebrand.
Maintainer: Eftekhar Alam Pranto. Branch `main` is protected: changes go through a pull request with a passing CI check; force pushes and branch deletes are blocked; release tags are protected.

Local git bundle: `ravxor-nyx4r4-v1.0.0.bundle` (created from tag `v1.0.0`).
