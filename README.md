# RAVXOR NYXARA

Collect logs, investigate alerts, and coordinate response on one Linux server. NYXARA combines SIEM and SOAR with a browser console, local detection rules, and optional AI assistance.
**1.3 evaluation** · [Behavior signals and limits](docs/FEATURE_VERIFICATION.md) · [Security review](docs/SECURITY_REVIEW.md) · [Hybrid TLS prerequisites](docs/pqc.md)


[Project site](https://ravxorsec.github.io/NYX4R4/) · [Quick start](#quick-start-on-linux) · [Documentation](#documentation) · [Download source](https://github.com/ravxorsec/NYX4R4/archive/refs/heads/main.zip) · [Report a vulnerability](SECURITY.md)

[![CI](https://github.com/ravxorsec/NYX4R4/actions/workflows/ci.yml/badge.svg)](https://github.com/ravxorsec/NYX4R4/actions/workflows/ci.yml) [![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE) [![Version](https://img.shields.io/badge/version-1.3.1-cyan.svg)](CHANGELOG.md) [![Python](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/)

> **Single-node evaluation build**
> Use a private Linux host. Read the [deployment limits](docs/production-review.md) before installation. The repository keeps its original URL and service identifiers for compatibility.

## What distinguishes NYXARA

Open Detection studio to see which shipped rules still match their tested YAML revision. Compare synthetic replay counts with recent source activity before interpreting a quiet alert queue. Review [coverage limits](docs/VERIFICATION.md) and the [competitive analysis](docs/competitive-analysis.md).

![Detection studio showing synthetic per-rule replay results in a local training workspace](docs/assets/replay.png)

| Goal | Start here |
|---|---|
| Evaluate locally | [Quick start](#quick-start-on-linux) or [step-by-step setup](docs/SETUP-GUIDE.md) |
| Connect systems | [Agent and API](docs/api.md) · [Syslog](docs/syslog.md) · [File imports](docs/tool-integrations.md) |
| Investigate an alert | [User manual](docs/user-manual.md) · [Detection rules](docs/detection-guide.md) · [Playbooks](docs/soar-guide.md) |
| Operate securely | [Hardening](docs/runbooks/hardening.md) · [Backup and restore](docs/runbooks/backup-restore.md) · [Upgrade](docs/runbooks/upgrade.md) |

## Console preview

![Command center with event volume, severity and rule charts](docs/assets/overview.png)

The training lab above contains synthetic events. Follow an alert from collection through investigation.

![Event flow from tenant mapping through case review](docs/assets/flow.svg)

| [Claim and triage alerts](docs/api.md#shift-handoff-and-triage) | [Review network signals](docs/tool-integrations.md) |
|---|---|
| [![Risk-ranked queue with owner filters](docs/assets/alerts.png)](docs/assets/alerts.png) | [![Flow analysis and network events](docs/assets/network.png)](docs/assets/network.png) |

For shift work, filter by **Unassigned**, claim an open alert, and use **Assigned to me** to track ownership. A competing claim returns a conflict. Open the alert to review the score and linked events. Use **Release to queue** to return unfinished work with an audit note.

<details>
<summary>Inspect a triaged alert and its risk breakdown</summary>

![Synthetic alert with severity, contributing factors and shift handoff control](docs/assets/triage.png)

[Read the analyst workflow](docs/user-manual.md#14-understanding-alerts-and-risk-scores)

</details>

Read the [agent setup](agent/collector/README.md) and the [architecture decision](docs/adr/0003-production-boundaries.md). Existing service paths and `NYX4R4_*` settings remain compatible.

## What NYXARA does

| Area | In this build |
|---|---|
| **Ingest & normalise** | API and agent ingestion with keys, optional [UDP/TCP syslog](docs/syslog.md), raw-event preservation, ECS-style normalisation, asset and identity enrichment, explicit backpressure metrics |
| **Detect** | Sigma-subset YAML engine: field matchers, boolean conditions, threshold aggregation, ordered sequences, ATT&CK mapping, positive/negative tests before publish |
| **Explain risk** | Transparent risk score with a full factor breakdown on every alert; dedup, grouping, suppression with expiry |
| **Investigate** | Alert queue, event stream, hunting language with saved hunts, asset/identity explorer with entity graph, cases with tasks, evidence hashes, timeline, comments |
| **Respond** | SOAR playbooks in YAML, typed action catalog (no shell), dry-run blast-radius preview, second-person approval for high-impact steps, rate-safe design |
| **AI / MCP security** | AI-BOM, MCP allowlist with per-tool permissions, agent call trail, deterministic prompt-injection and secret guardrail with redaction, AI guardrail alerts (blocked calls are never silent), AI proactive hunt over the open queue, AI-drafted playbooks with validation, DLP text classification |
| **Network monitor** | Flow-record analysis for C2 beaconing, port scans, DNS tunneling/DGA, and large outbound transfers. Deterministic; no raw packet capture in this build |
| **Honeypot** | Built-in HTTP decoy with selectable scenarios (general business, banking, retail, healthcare, education, government, manufacturing and regional business) and geo fields (organization, city, country). Every access is logged and raises an alert. A real hit triggers the auto responder at once: source IP blocked and a case opened. All decoy data is fake |
| **Agent install** | Install button on the sign-in screen and Agents page. Per-host single-use enrollment token, auto-detected server URL, Linux/macOS shell and Windows PowerShell installers; static (IP-pinned) or dynamic mode; host onboarding posture report |
| **MCP server (AI agents)** | Real MCP endpoint at `POST /mcp` (Streamable HTTP, JSON-RPC 2.0, revision 2025-06-18) with scoped keys, 8 tools, audit trail, and a stdlib-only stdio bridge for desktop AI clients. Agents can read alerts and stats and import artifacts; they cannot run tools or actions |
| **Behavior analytics** | UEBA-lite checks: new source IP, off-hours login, dormant account, multi-host fan-out, first-seen process, event-rate spike. Deterministic and explainable |
| **Tool artifact import (automatic)** | Parses captured output from 21 tools: nmap, Wireshark/tshark, tcpdump, Zeek (Bro), Suricata, Snort, OSSEC/Wazuh, Security Onion, Splunk, ELK Stack, OpenVAS, YARA, ClamAV, MISP, Any.run, Cuckoo, Velociraptor, Autopsy, Ghidra, and Metasploit. Auto-detects the format; the drop folder `<data>/import` is imported by the scheduler. Never runs those tools |
| **Local AI runtime (optional)** | Free, local by default (Ollama-compatible). The installer can pull a small model through an existing local Ollama service. Skip with `--no-ai` or use `--offline`. Explain an alert, ask questions, summarize a case, draft a rule, run an AI hunt, draft a playbook. Deterministic fallback when no model is configured. Model text cannot run actions |
| **Local AI automation** | Detect records recommendations. Protect can open cases and propose containment for independent review. |
| **Zero trust & layered defense** | Zero-trust decisions (default deny for unmanaged assets, posture, MFA, isolation, block list), OSI layer 1–7 coverage view, IDS/IPS signature checks with detect/block modes, email threat checks with sender/domain blocking, automatic defense action log |
| **Asset inventory** | Add and monitor servers, workstations, network devices, IoT, mobile (Android/iPhone), cameras, printers, PLC/OT, payment and ERP assets. Each type has a guide. Shows monitored and unmonitored assets |
| **Payment, ERP, OSINT & social** | Payment gateway integrations (bKash, Nagad, Rocket, SSLCOMMERZ, Stripe, PayPal, Adyen, custom), ERP integrations (ERPNext, Odoo, SAP, Oracle, Tally, custom), employee exposure check, social account visibility check, dark web/breach check with import and optional HIBP key, API key handling for providers |
| **Browser trust & updates** | CA certificate download with browser install guides (Chrome, Edge, Firefox, Safari, Windows, macOS, Linux, Android, iOS). Optional update: ask for SHA256 from GitHub, verify against the downloaded file and SHA256SUMS, then apply. Weekly GitHub update check from the scheduler |
| **Compliance** | Frameworks include NIST CSF 2.0, ISO 27001, NIST 800-53/800-171, CIS v8, SOC 2, GDPR, HIPAA, PCI DSS, CMMC 2.0, ISO 27017, MITRE ATT&CK, regional cybersecurity laws and banking security guidelines (readiness mapping, not a certification) |
| **Live updates** | Server-sent events stream new alerts and stats to the console |
| **Operations** | One-click hot backup zip with SHA-256 manifest, optional cold backup folder, live telemetry strip (disk, memory, hot/cold backups, AI, honeypot hits), multi-monitor/presentation mode, alert sound, CSV exports, session list and revoke, maintenance scheduler, intel JSON/CSV import |
| **Network & access** | LAN reachability, IP allowlist with CIDR validation, address auto-detection, server URL for agents, loopback by default with optional TLS LAN access |
| **DLP & threat intel** | Per-host file-type DLP policies (name/extension based; agents do not read file contents), optional TI provider API config (URLhaus, OTX, AbuseIPDB, MISP, custom CSV) disabled by default in air-gap mode |
| **Purple team** | ATT&CK technique catalog, coverage matrix, coverage scoring from published rules, safe emulation planning in purple mode with a written scope |
| **Red mode** | Ships disabled. Requires a signed capability pack, the red-team operator role, and a written authorisation record. No active exploitation is implemented |
| **Govern** | Argon2id, TOTP MFA, recovery codes, RBAC with thirteen roles (including SOC manager, threat hunter, IR lead, compliance officer, endpoint admin, network analyst), CSRF, strict CSP, tenant isolation, hash-chained audit log with major-action flag, reports (posture, executive, SOC shift, host onboarding, network, incident, purple, AI, compliance, audit) |
| **Deception** | Canary URLs / tokens plus the built-in honeypot, each raising a high-confidence alert through the pipeline on first touch |
| **Endpoint agent** | Single-file Python agent: enrolment token, process/auth/file/network collection, disk buffer, at-least-once delivery, heartbeat, no remote shell. v0.2.0 adds macOS/Windows collection fallbacks |

See [docs/defense.md](docs/defense.md) for zero trust, OSI layers, IDS/IPS, asset types, and update checks, [docs/osint.md](docs/osint.md) for exposure and dark web checks, [docs/tool-integrations.md](docs/tool-integrations.md) for artifact import formats and tool analysis, [docs/mcp.md](docs/mcp.md) for the MCP server and agent bridge, and [docs/ai-security.md](docs/ai-security.md) for the optional local AI runtime.

## Quick start on Linux

These commands install the current branch. Inspect the checkout and the installer before granting root access.

```bash
git clone https://github.com/ravxorsec/NYX4R4.git && cd NYX4R4
./install.sh --check
sudo ./install.sh --loopback
```

The installer creates a service account, configures TLS and backups, and starts the console on `https://127.0.0.1:9999`. Change the one-time password and enrol MFA. Keep loopback access until you have configured a trusted certificate and network restrictions.

- Use `--no-ai` to skip the Ollama runtime and model download.
- Use `--offline <dir>` with a prepared [offline bundle](docs/installation.md).
- Review the [installation reference](docs/installation.md) before using `--lan` for remote agents.

### Evaluate without root

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
PYTHONPATH=backend NYX4R4_DATA=./data .venv/bin/python -m nyx4r4 init
PYTHONPATH=backend NYX4R4_DATA=./data .venv/bin/python -m nyx4r4 serve
# optional synthetic data (clearly labelled, never automatic):
PYTHONPATH=backend NYX4R4_DATA=./data NYX4R4_DEMO_MODE=1 .venv/bin/python -m nyx4r4 seed-demo
```

Then open `http://127.0.0.1:9999`, sign in with `admin@nyx4r4.local` and the one-time password from `data/initial-admin.txt`, change the password, and enrol MFA.

## Architecture

```text
 Agent / API / (future connectors)
            │  HTTPS + API key / agent token
            ▼
 ┌────────────────────── FastAPI monolith (single node) ─────────────────────┐
 │  Auth & RBAC ─ CSRF ─ CSP ─ rate limit ─ tenant context                   │
 │  Ingest → validate → keep raw → normalise (ECS-style) → enrich           │
 │        → detection engine (thresholds, sequences) → risk fusion           │
 │        → alerts / notifications / audit chain                             │
 │  SOAR · AI/MCP guardrail · purple planner · reports · compliance          │
 │  SQLite metadata + events store (single-node demo → production path       │
 │  is PostgreSQL + ClickHouse + NATS/Valkey, see docs/architecture.md)      │
 └───────────────────────────────────────────────────────────────────────────┘
            │
            ▼
  Console: static SPA (no build step, strict CSP) + REST API
```

Detailed design, trust boundaries, and data flow: [docs/architecture.md](docs/architecture.md). Threat model: [docs/threat-model.md](docs/threat-model.md). Decisions: [docs/adr/](docs/adr/).

## Repository layout

```text
backend/nyx4r4/        API, pipeline, detection, risk, SOAR, AI, MCP server, parsers, purple, reports, auth
frontend/              Console SPA (index.html, styles.css, app.js, views2.js–views5.js, brand assets)
agent/nyx4r4_agent.py  Endpoint agent (standard library only)
agent/nyx4r4_mcp_stdio.py  MCP stdio bridge for desktop AI clients (standard library only)
detections/            38 bundled Sigma-style rules
playbooks/             6 starter SOAR playbooks
tests/                 Automated regression tests (pytest)
docs/                  Architecture, manual, runbooks, API, MCP, tool analysis, ADRs, verification report
deploy/                systemd/OpenRC/SysV units, backup timer, TLS proxy example, offline bundle, AI helper, install-from-github.sh
install.sh             Cross-distro installer
uninstall.sh           Uninstaller
Dockerfile, docker-compose.yml  Single-node container definitions
tools/                 Utilities (doctor self-check, content validator, SHA256-verified update.py, screenshot check)
```

## Security posture (honest summary)

- Passwords: Argon2id. Sessions: httpOnly, SameSite=Strict cookies; CSRF token on every state change.
- MFA: TOTP (RFC 6238) with one-time recovery codes.
- Audit: append-only table with SHA-256 hash chain; `GET /api/audit/verify` detects edits.
- Isolation: every query is scoped by tenant; super-admin context switching is explicit and audited.
- Actions: typed catalog only; no shell; high-impact steps need a second, different approver; protected assets produce warnings in the blast-radius preview.
- Transport: the installer binds to loopback by default. Use `--lan` for remote agents and enable the IP allowlist on untrusted LANs. TLS is supported via certificates; HSTS is sent only over TLS.
- Review proposed containment with a second authorized analyst. Check automatic honeypot and IDS policy separately before connecting sensors.
- Known limits: SQLite single-node only; no mTLS/agent certificate rotation yet; outbound notifications are an in-app queue; vendor cloud/SIEM connectors and UEBA baselines are not built; network monitoring analyzes submitted flow records (no raw packet capture); Windows installer is PowerShell (no signed .exe); DLP uses file names/types (no content inspection); social media and dark web API lookups need provider keys and access approval; browser/OSINT page reads are read-only and public only. Full list: [docs/VERIFICATION.md](docs/VERIFICATION.md).

## Documentation

- [Setup guide (step by step)](docs/SETUP-GUIDE.md) · [Installation reference](docs/installation.md) · [Administration](docs/administration.md) · [User manual (39 chapters)](docs/user-manual.md)
- [Detection guide](docs/detection-guide.md) · [SOAR guide](docs/soar-guide.md) · [AI security](docs/ai-security.md) · [MCP server](docs/mcp.md) · [Tool integrations](docs/tool-integrations.md) · [Red-team safety](docs/red-team-safety.md)
- [Defense, zero trust, OSI, IDS/IPS, email](docs/defense.md) · [Local AI automation](docs/ai-automation.md) · [OSINT, social, dark web](docs/osint.md) · [CA certificate install for browsers](docs/ca-install.md) · [Banking compliance mapping](docs/banking-compliance.md)
- [API reference](docs/api.md) · [Troubleshooting](docs/troubleshooting.md) · [Runbooks](docs/runbooks/)
- [Roadmap](ROADMAP.md) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

## Frequently asked questions

**What is RAVXOR NYXARA?**
RAVXOR NYXARA is a self-hosted security operations platform. It combines log ingestion, SIEM-style detection rules, alert triage, threat hunting, case management, SOAR playbooks, threat intelligence, an endpoint agent, and an MCP server for AI assistants in one Python application.

**Is NYXARA a free alternative to paid SIEM and SOAR tools?**
Yes. NYXARA is free to use under its Apache-2.0 license and needs no paid license or cloud service. The Apache license permits modification and redistribution under its terms. It is built for one Linux server: a homelab, a small SOC, a university lab, or an isolated network. It is not a drop-in replacement for a large enterprise SIEM cluster; see [docs/VERIFICATION.md](docs/VERIFICATION.md) for limits.

**Does NYXARA work offline?**
Yes. Offline installs disable scheduled GitHub checks. For an existing installation, set `NYX4R4_CHECK_UPDATES=0` and restart the service. The default installer does download Ollama and one small model (use `--offline` or `--no-ai` to skip). Core detection, SOAR, and audit make no outbound call. External threat-intel providers are off by default in air-gap mode.

**How is it secured?**
Argon2id password hashing, TOTP MFA with recovery codes, role-based access control, tenant isolation, CSRF tokens, a strict Content-Security-Policy, rate-limited login, hash-chained audit logs, and second-person approval for high-impact playbook steps. Offensive features are off by default. See [SECURITY.md](SECURITY.md) and [docs/threat-model.md](docs/threat-model.md).

**Does NYXARA execute security tools like nmap or Metasploit?**
No. It parses captured output from 21 tools and imports it as events. It never runs those tools or a shell command.

**Which platforms are supported?**
Linux. The installer supports Debian/Ubuntu, Fedora/RHEL/Rocky/Alma, Arch, openSUSE/SLES, and Alpine with systemd, OpenRC, runit, or SysV init. A Dockerfile and docker-compose file are included.

**How do I get help or report a security issue?**
Open a GitHub issue for bugs and questions. Use the private reporting instructions in [SECURITY.md](SECURITY.md).

## Legal and ethical use

NYXARA includes offensive-testing *planning* features (purple and red modes). Use them only on systems you own or have **explicit written authorisation** to test. See [docs/red-team-safety.md](docs/red-team-safety.md) and [SECURITY.md](SECURITY.md).

## License

Licensed under [Apache-2.0](LICENSE). See [NOTICE](NOTICE) for attribution and third-party licenses.

## Maintainers

NYXARA by Eftekhar Alam Pranto

[@ravxorsec](https://github.com/ravxorsec) · [@Pranto-Sec](https://github.com/Pranto-Sec)

[Repository permissions](docs/adr/0007-maintainers.md) · [Recheck report](docs/RAVXOR_NYXARA_RECHECK_REPORT.md)

## Deployment boundaries

[Open the Fusion Center guide](docs/fusion.md) to route overdue alerts, measure response times and check source formats. [Estimate EPS and storage](https://ravxorsec.github.io/NYX4R4/#planner) before a pilot.

![Fusion Center with synthetic activity](docs/assets/fusion.png)

For enterprise and industrial evaluations, start with a restricted log replica. Measure peak ingest, recovery and access separation before expanding scope. See the [claims matrix](docs/VERIFICATION.md), [scale rehearsal](docs/enterprise.md) and [canary guide](docs/deception.md).

```mermaid
flowchart LR
  A[Agents and API] --> B[Tenant validation]
  S[Passive sensors and syslog] --> B
  C[Canaries] --> B
  B --> D[Normalize and evaluate]
  D --> E[(Single-node SQLite)]
  E --> F[Hunt and investigate]
  F --> G[Playbook review]
  G --> H[Audited response]
  E --> I[Offline tenant export]
```
