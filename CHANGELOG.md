# Changelog

## Unreleased · main
- Require an explicit active tenant for CLI imports, MCP credentials and sample data on shared nodes. Charge API and MCP artifact imports against the same tenant limit as event batches.
- Preserve queued exports on backpressure, handle long archive names, reject invalid UTF-8 and prevent overlapping maintenance imports within a process. The console checks file sizes in bytes and shows the current drop-folder status.
- Save decoy settings and their audit record together. Disable unscoped public decoys on shared nodes. Keep case creation for sensor hits under the decoy policy so AI evaluation cannot create an extra case.
- Use the configured port and TLS mode for local MCP client templates. Roll back key creation if audit recording fails.
- Add 20 service detections and eight typed investigation procedures. Preserve source-specific scanner evidence in a single alert, handle suppression dispositions explicitly and compare numeric identifiers without rounding adjacent integers.
- Add ten detections and five review playbooks for recovery, account sharing, workload privilege, build integrity and object access. Count workflow families independently of step order.
- Gate automatic changes with sliding limits and reversible local blocks. Add Basic navigation, shift handover, closure snapshots and optional restore and validation drills.
- Publish the runtime schema, dependency inventory, PostgreSQL staging check and internal audit evidence. SQLite remains the application database.

- Correlate alerts across one asset, import ten additional scanner report formats and monitor automatic case decisions.
- Add two optional task fields to case creation. Existing case steps still work without them.

- Expand the [detection and response library](docs/MASSIVE_EXPANSION_REPORT.md) to 235 replayed rules and 100 tested playbooks.
- Require matching replay evidence for covered techniques. Preserve edited tenant policies and flag missing playbook inputs.
- Normalize TargetFilename and sender domains. Distinguish private ACL updates from public access and match monitored directory children.

## 1.5.2

- Download the original report from the console or History. The server checks tenant access and logs a digest for each download.
- Preserve escaped pipes and multiple rows in HTML. Include fleet, queue, risk, onboarding and audit sections in JSON and CSV where applicable.
- Report unavailable files as 404. Keep the reports directory with the database when migrating an installation.
- Group setup, investigation, operation and historical verification links in the operator hub.

## 1.5.1

- Correct missing-entity correlations, process ancestry detection, UTC windows and historical IP checks. Align nyx-1013 wording with its single failure followed by success.
- Fix hunt comparisons. Use >= for minimum severity. Require explicit tenant context for shared artifact imports. Reissue agents for UTF-16 DLP checks and sample change tracking.
- Expand the shift handover and structured exports, exclude resolved cases from open lists, harden CSV cells and ignore expired exposure matches.
- Back up data before applying the additive indicator index. Existing stored reports and rule descriptions remain historical snapshots.


## 1.5.0

- Fix Windows enrollment hostname expansion and report the invalid enrollment field.
- Add host monitoring, scoped file selection, framework evidence, repeat reminders and shareable filters.
- Restrict built-in sample events to Training and offer resource-based local model tiers.

- Restore target details and warnings when a playbook pauses for another approval.

- Enforce explicit review steps and align dry-run approval previews. SOAR messages and endpoint requests now return request-only receipts. Check integrations that read notified, queued or chain_of_custody.
- Separate HTTP methods in the internal route schema for canary and decoy handlers.

## 1.4.0

- Choose Training or Deployment and select modules. Review network access before installing. Deployment now listens on all IPv4 interfaces with TLS by default.
- Generate signed agent scripts from an authenticated session. Verify the public key independently. Retire the public script builder.
- Open detection coverage directly and generate a scoped checklist without changing console modes.
- Review response suggestions per rule. Back up the database before upgrading. Existing service environment files require separate review.

## 1.3.1

- Install service-readable application files from private checkouts and isolate Python dependency permissions from the operator’s umask. Rebuild the Linux image with updated distribution packages.
- Credit both maintainers and document GitHub access boundaries.

## 1.3.0

- Add behavior signals and a synthetic evaluation in AI and MCP. Review tenant event references from case details. Preserve peak risk reasoning during grouping.
- Require explicit online exposure scope and authorization. Fix console exposure routes and make automatic case creation atomic.
- Show the first-login file location in the installer. Verify agent download digests.

## 1.2.0

- Create the dedicated BusyBox service group on Alpine and install util-linux on minimal Fedora. Use an existing local Ollama service and avoid executing a downloaded installer as root. For a new AI deployment, install the runtime separately from a trusted package source.
- Review custom rules before upgrade. Numeric comparisons reject non-finite values, exists requires a YAML boolean and count requires a positive integer.

- Replay synthetic positives and negatives for 38 rules, inspect recent source arrivals and translate a limited Sigma subset offline.
- Separate ambiguous threshold groups, honor missing-field predicates and reject rule-key changes.
- Read LEEF attributes and common JSON aliases. Handle malformed CSV and enforce a second XML boundary.
- Save per-user display choices, search workspaces and disable selected AI tasks. Hash-lock Python runtime dependencies.
- Back up before upgrade. Startup adds an index on tenant and arrival ID. Allow disk space and a maintenance window for existing event tables. Old binaries can ignore the index.

## 1.1.2

- Keep setup status and names scoped to the selected tenant. Anonymous setup checks omit organization details. Record activity against the current session and reject invalid expiry timestamps. Session lifetime is fixed at issuance. No schema change from 1.1.1.

## 1.1.1

- Commit administration changes with audit entries and limit recorded fields. Restrict backup path configuration, reject invalid retention periods and correct security administrator saves.
- Require a tenant archive write record before expiry. A missing audit record prevents automatic expiration. Review the [upgrade notes](docs/administration.md). No schema change from 1.1.0.

## 1.1.0

- Added Fusion Center, response timings, reviewed team escalation, source hints, archive policy and a local EPS planner.

- Added passive industrial labels, canary observations, API quotas, MCP deviation alerts and tenant staging. See [verification](docs/VERIFICATION.md).
- Back up SQLite before schema v9. Restart pending approvals from the reviewed playbook. Direct containment shortcuts are unavailable. Recheck proxy trust and issue separate MCP import grants.
- For rollback restore matching data and binaries. Cluster deployment remains a design.

- Alert ownership, status and take-action writes now commit with their audit records. Fixed the Triage button and added a release control.
- API change for integrations using PATCH to assign alerts. Use the claim endpoint for self-assignment. Direct reassignment now requires an administrator and a tenant-local investigator. Closure notes must contain text and fit within 1,000 characters.

- Added paginated alert ownership filters and audited claims. Corrected stream status and fleet health, and restricted telemetry paths to administrators.

- NYXARA development branch with Apache-2.0 core, Go inventory collector, capacity probes, expanded triage playbooks and a reduced-motion interface. See [release gates](docs/production-review.md).

- Optional [UDP and TCP syslog](docs/syslog.md) routes mapped senders through the existing ingest pipeline and counts drops. It is disabled by default.
- Login now consumes recovery codes once. Console fixes preserve generated credentials until dismissed and stop live updates for revoked sessions.
- The installer defaults to loopback. Remote agents require `--lan` with TLS. Offline setup verifies the bundle and disables scheduled GitHub checks.
- The updater requires both the operator digest and the release manifest. It checks destinations before replacing files.
- Account setup now updates the administrator and organization together. Password changes revoke other sessions.
- Backups include network settings and large evidence files. The console displays correct storage units and retained archive counts.
- Mobile navigation, narrow layouts, website license information and installation instructions were corrected.

- **Local AI automation**: new tenant policy and console view. New alerts are evaluated at once. Detect mode records decisions and recommended actions. Admin-granted protect mode blocks validated IPs, domains, email senders and hashes, isolates hosts, disables identities, and opens a linked case. Adds local-loopback guard, per-action switches, threshold, idempotent re-runs, optional advisory model review, schema v8 `ai_decisions` table, and tests. Defense edge-case fixes and owner-only branding cleanup are also included.

All notable changes to RAVXOR NYXARA are listed here. The format follows Keep a Changelog and the project uses semantic versioning.

## v1.0.0 — defense and OSINT update

- Honeypot scenarios (general business, banking, retail, healthcare, education, government, manufacturing and regional business) with organization, city, and country fields. Real hits now block the source IP and open a case at once.
- Zero-trust check with default deny, trust factors, and critical-asset isolation. OSI layer 1–7 coverage view.
- IDS/IPS signature checks with detect and block modes. Email threat checks with sender/domain blocking.
- Asset inventory for servers, network devices, IoT, mobile (Android/iPhone), cameras, printers, PLC, payment, and ERP assets, with setup guides and monitored/unmonitored status.
- Payment gateway integrations (bKash, Nagad, Rocket, SSLCOMMERZ, Stripe, PayPal, Adyen, custom) and ERP integrations (ERPNext, Odoo, SAP, Oracle, Tally, custom) with webhook event checks.
- OSINT: social account visibility checks, employee exposure check, breach import, dark web check with optional HIBP key, exposure reports.
- CA certificate download and browser install guide. SHA256-verified optional update tool (`tools/update.py`, `install.sh --update`) and weekly GitHub update check.
- Banking ICT security readiness mapping. New rules nyx-1033 to nyx-1037.
- License changed to RAVXOR NYX4R4 Source-Available License 1.0 (use allowed; copying and redistribution need written permission).
- Fixed a pipeline bug where an event with an IP but no hostname could raise NameError during asset enrichment.

## [1.0.0] — 2026-12-18

First public release of **RAVXOR NYXARA** (Apache-2.0, single-node Linux) under Ravxor (owner and maintainer: Eftekhar Alam Pranto).

### Included

- **RAVXOR NYXARA name and paths**: new product name, Python package `nyx4r4`, CLI `python -m nyx4r4`, environment variables `NYX4R4_*`, service units `nyx4r4.service` / `nyx4r4-backup.*`, `X-Nyx4r4-Signature` ingest header, data paths and default login `admin@nyx4r4.local`.
- **Ingest and detection**: API and agent ingestion with scoped keys, raw-event retention, ECS-style normalisation, asset and identity enrichment; Sigma-subset YAML engine with matchers, thresholds, ordered sequences, ATT&CK mapping, and positive/negative tests before publish.
- **Triage and response**: explainable risk score with factor breakdown, dedup, grouping, expiring suppressions, alert queue, hunting language with saved hunts, asset/identity graph, cases with tasks and evidence hashes, YAML SOAR playbooks with typed actions, dry-run preview, and second-person approval for high-impact steps.
- **AI and MCP security**: AI-BOM, MCP allowlist with per-tool permissions, agent call trail, deterministic prompt-injection and secret guardrail with alerts on blocked calls, AI proactive hunt, AI-drafted playbooks with validation, DLP text classification and per-host file-type DLP policies, optional local Ollama-compatible AI runtime (default server-side Ollama in the installer) with deterministic fallback, and a real MCP server at `POST /mcp` (Streamable HTTP, JSON-RPC 2.0, revision 2025-06-18) with 8 scoped tools and a stdlib-only stdio bridge.
- **Analytics and content**: UEBA-lite behavior checks, 32 bundled detection rules (including honeypot, AI guardrail, beaconing, port scan, DNS tunnel, and exfiltration), 6 starter playbooks, threat-intel indicator import with optional provider API config (URLhaus, OTX, AbuseIPDB, MISP, custom CSV) disabled by default in air-gap mode, ATT&CK coverage and safe planning, deception canary tokens, reports (posture, executive, SOC shift, host onboarding, network, incident, coverage, AI, compliance, audit), and compliance mapping including NIST 800-171, CMMC 2.0, ISO 27017, ATT&CK coverage, and regional cybersecurity requirements.
- **Tool artifact import**: automatic parser selection for 21 tools (nmap, Wireshark/tshark, tcpdump, Zeek, Suricata, Snort, host IDS, Security Onion, search platform, ELK, OpenVAS, YARA, ClamAV, MISP, Any.run, Cuckoo, Velociraptor, Autopsy, Ghidra, Metasploit). Parses captured files only; never runs the tools.
- **Endpoint agent**: stdlib-only agent v0.2.0 with enrolment token, process/auth/file/network collection, disk buffer, at-least-once delivery, heartbeat, no remote shell, macOS/Windows collection fallbacks. Sign-in and Agents page expose **Install Agent** with per-host single-use tokens, auto-detected server URL, Linux/macOS shell and Windows PowerShell installers, static (IP-pinned) or dynamic mode, and an automatic host onboarding posture report.
- **Network and deception**: active network flow analysis (beaconing, port scans, DNS tunneling/DGA, large outbound transfers) from submitted flow records; built-in HTTP honeypot with a configurable business scenario on `/honeypot/<path>` feeding the alert pipeline.
- **Console and branding**: RAVXOR graphite theme and brand assets (wordmark, mark, favicon, fonts), Alert Install button on sign-in, multi-monitor/presentation mode, telemetry strip (disk, memory, hot/cold backups, AI status, honeypot hits), critical alert sound, Take Action bar on alerts (isolate host, block IP, open case, assign to me), Network and Honeypot views, DLP policy UI, TI provider UI, AI hunt and AI playbook buttons, audit major-action flag.
- **Access and roles**: LAN reachability settings, IP allowlist with CIDR validation, network auto-detection, installer LAN bind by default with `--loopback` and `--no-ai`; RBAC expanded with `soc_manager`, `threat_hunter`, `ir_lead`, `compliance_officer`, `endpoint_admin`, `network_analyst`, and `manage_agents` capability.
- **Operations**: cross-distro installer (apt, dnf/yum, pacman, zypper, apk; systemd, OpenRC, runit, SysV), uninstaller, hot backup zip with SHA-256 manifest plus optional cold backup folder, telemetry API, CSV exports, session list and revoke, maintenance scheduler, Dockerfile, docker-compose, offline bundle scripts, and `tools/doctor.py`.
- **Security**: Argon2id passwords, TOTP MFA with recovery codes, RBAC with thirteen roles, CSRF on state changes, strict CSP and security headers, tenant isolation, LAN allowlist enforced in middleware when LAN access is off, login rate limiting, token hashing, hash-chained audit log with verification, 16 MB ASGI body limit (chunked uploads included), 2 MB MCP body cap, HMAC-signed agent ingest, CSV formula escaping, strict boolean validation for approval, publish, DLP and settings flags, DNS and redirect SSRF checks for threat-intel feeds, honeypot rate limiting, signed installer CA embedding, and input validation that returns 422 instead of 500.
- **Quality**: 134 automated tests pass; content validator (32 rules), Python compile checks, shell syntax checks, JavaScript syntax checks, and `./install.sh --check` pass. See [docs/VERIFICATION.md](docs/VERIFICATION.md) for what was tested and what was not.
- **SEO and public project page**: GitHub Pages landing page at https://ravxorsec.github.io/NYX4R4/ with meta tags, structured data, FAQ, `robots.txt`, `sitemap.xml`, and `.well-known/security.txt`.

### Upgrade notes

This is the first public release. There is no earlier public version to upgrade from. Start with a fresh data directory.
