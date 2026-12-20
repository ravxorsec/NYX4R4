# File audit

266 tracked paths including this index. Rows record file purpose and the available check. A source or configuration check does not establish that a provider, device or operating system works in production. See [claim evidence](CLAIM_VERIFICATION.md) for operational limits. Historical reports describe the versions named in them.


## Root

| Path | Purpose or stated scope | Check |
|---|---|---|
| `.dockerignore` | Container build exclusions | Source or configuration |

## .github

| Path | Purpose or stated scope | Check |
|---|---|---|
| `.github/CODEOWNERS` | Review routing. Maintainer credits do not confer permissions. | Source or configuration |
| `.github/ISSUE_TEMPLATE/bug_report.md` | Defect reproduction template | Document scope |
| `.github/ISSUE_TEMPLATE/config.yml` | GitHub issue routing | Source or configuration |
| `.github/ISSUE_TEMPLATE/feature_request.md` | Feature proposal template | Document scope |
| `.github/dependabot.yml` | Dependency update scheduling | Source or configuration |
| `.github/pull_request_template.md` | Contributor checklist | Document scope |
| `.github/workflows/ci.yml` | Pull request and main test gates | Source or configuration |
| `.github/workflows/provenance.yml` | Release checksum verification and attestation | Source or configuration |

## Root

| Path | Purpose or stated scope | Check |
|---|---|---|
| `.gitignore` | Local environment and runtime exclusions | Source or configuration |
| `.gitleaksignore` | Scanner exception list | Source or configuration |
| `CHANGELOG.md` | Release chronology. Branch changes are separate from published artifacts. | Document scope |
| `CODE_OF_CONDUCT.md` | Code of conduct | Document scope |
| `CONTRIBUTING.md` | Contributing to RAVXOR NYXARA | Document scope |
| `Dockerfile` | Builds the single-node Linux image | Source or configuration |
| `LICENSE` | Apache-2.0 terms | Source or configuration |
| `Makefile` | Local development and verification targets | Source or configuration |
| `NOTICE` | Attribution record | Source or configuration |
| `README.md` | Entry points and limits. Updated the meaning of SOAR results. | Document scope |
| `ROADMAP.md` | Roadmap | Document scope |
| `SECURITY.md` | Disclosure and hardening. Removed outdated risk heading. | Document scope |
| `THIRD_PARTY_NOTICES.md` | Third-party notices | Document scope |

## agent

| Path | Purpose or stated scope | Check |
|---|---|---|
| `agent/collector/README.md` | NYXARA inventory collector | Document scope |
| `agent/collector/go.mod` | Collector module requirements | Source or configuration |
| `agent/collector/main.go` | Optional Go inventory collector | Source or configuration |
| `agent/collector/main_test.go` | Collector unit checks | Source or configuration |
| `agent/nyx4r4_agent.py` | RAVXOR NYXARA endpoint agent (Linux-first, single file, standard library only). | Python syntax and lint |
| `agent/nyx4r4_mcp_stdio.py` | RAVXOR NYXARA MCP stdio bridge. | Python syntax and lint |

## backend

| Path | Purpose or stated scope | Check |
|---|---|---|
| `backend/nyx4r4/__init__.py` | RAVXOR NYXARA — unified security operations platform (open core). | Python syntax and lint |
| `backend/nyx4r4/__main__.py` | CLI entry point: `python -m nyx4r4 serve/init/seed-demo/verify`. | Python syntax and lint |
| `backend/nyx4r4/ai_automation.py` | Local alert assessment and case creation. | Python syntax and lint |
| `backend/nyx4r4/ai_runtime.py` | Optional assistant tasks for configured model endpoints | Python syntax and lint |
| `backend/nyx4r4/app.py` | FastAPI application: middleware, security headers, static console, routers. | Python syntax and lint |
| `backend/nyx4r4/archive.py` | Archive one bounded batch per maintenance tick on a dedicated operator mount. | Python syntax and lint |
| `backend/nyx4r4/auth.py` | Sessions, login challenges, tenant resolution, and capability checks. | Python syntax and lint |
| `backend/nyx4r4/autoimport.py` | Automatic artifact import: format detection, shared ingest, and drop folder. | Python syntax and lint |
| `backend/nyx4r4/backups.py` | Consistent SQLite backup archives, shared by the API route and the CLI. | Python syntax and lint |
| `backend/nyx4r4/behavior.py` | Bounded sensor summaries. No samples are executed and no network calls are made. | Python syntax and lint |
| `backend/nyx4r4/canary.py` | Passive access observations. No remote lookups or active callbacks. | Python syntax and lint |
| `backend/nyx4r4/compliance.py` | Compliance evidence mapping (informational, never a certification). | Python syntax and lint |
| `backend/nyx4r4/config.py` | Runtime configuration. | Python syntax and lint |
| `backend/nyx4r4/db.py` | SQLite metadata store and schema migrations. | Python syntax and lint |
| `backend/nyx4r4/defense.py` | Zero-trust decisions, layered defense, asset inventory, and exposure checks. | Python syntax and lint |
| `backend/nyx4r4/detection.py` | Field extraction, rule matching, sequences and thresholds | Python syntax and lint |
| `backend/nyx4r4/fusion.py` | Tenant-local shift metrics and reviewed operational controls. | Python syntax and lint |
| `backend/nyx4r4/guardrail.py` | AI guardrails: deterministic, explainable first line for prompts and tool calls. | Python syntax and lint |
| `backend/nyx4r4/honeypot.py` | Built-in lightweight web honeypot with selectable scenarios and geo context. | Python syntax and lint |
| `backend/nyx4r4/installer_signing.py` | Detached signatures for private enrollment scripts, separate from TLS keys. | Python syntax and lint |
| `backend/nyx4r4/log_profiles.py` | Extract bounded fields. Family hints never confer trust. | Python syntax and lint |
| `backend/nyx4r4/maintenance.py` | Scheduled maintenance: retention, session cleanup, expiry handling. | Python syntax and lint |
| `backend/nyx4r4/mcp.py` | MCP (Model Context Protocol) server for RAVXOR NYXARA. | Python syntax and lint |
| `backend/nyx4r4/mcp_policy.py` | Scoped MCP observation. Store call metadata without tool arguments or results. | Python syntax and lint |
| `backend/nyx4r4/models.py` | Request models and shared enums. | Python syntax and lint |
| `backend/nyx4r4/network_monitor.py` | Analyze submitted flows and flag anomalies. No packet capture. | Python syntax and lint |
| `backend/nyx4r4/network_settings.py` | Network reachability configuration, IP allowlist, and address auto-detection. | Python syntax and lint |
| `backend/nyx4r4/onboarding.py` | Host onboarding posture checks. | Python syntax and lint |
| `backend/nyx4r4/operations.py` | Tenant intake budgets and passive industrial safety policy. | Python syntax and lint |
| `backend/nyx4r4/parsers.py` | Parsers for output from common security tools. | Python syntax and lint |
| `backend/nyx4r4/pipeline.py` | Ingestion → normalize → enrich → detect → fuse. | Python syntax and lint |
| `backend/nyx4r4/purple.py` | Detection coverage and local validation planning. | Python syntax and lint |
| `backend/nyx4r4/replay.py` | Synthetic acceptance tests. Never write events or read tenant telemetry. | Python syntax and lint |
| `backend/nyx4r4/reports.py` | Reporting: deterministic reports from platform data in Markdown, HTML, JSON, CSV. | Python syntax and lint |
| `backend/nyx4r4/risk.py` | Explainable risk fusion. | Python syntax and lint |
| `backend/nyx4r4/routes_admin.py` | Users, audit, API keys, settings, notifications, tenants, and system status. | Python syntax and lint |
| `backend/nyx4r4/routes_auth.py` | Authentication, first-run setup, MFA, and session endpoints. | Python syntax and lint |
| `backend/nyx4r4/routes_content.py` | Content and canary routes. Split GET and HEAD schema entries. | Python syntax and lint |
| `backend/nyx4r4/routes_defense.py` | Zero-trust, layered defense, OSINT, integrations, CA, and update endpoints. | Python syntax and lint |
| `backend/nyx4r4/routes_extra.py` | Operations endpoints: maintenance, backups, sessions, exports, intel import, red auth revoke. | Python syntax and lint |
| `backend/nyx4r4/routes_mcp.py` | MCP endpoints: the agent-facing JSON-RPC surface and its console helpers. | Python syntax and lint |
| `backend/nyx4r4/routes_ops.py` | Ingestion, events, hunting, alerts, cases, assets, identities, and agents. | Python syntax and lint |
| `backend/nyx4r4/routes_v1.py` | Enrollment and decoy routes. Split GET and POST schema entries. | Python syntax and lint |
| `backend/nyx4r4/security.py` | Security primitives: Argon2id, TOTP, sessions, CSRF, rate limiting, audit chain. | Python syntax and lint |
| `backend/nyx4r4/seed.py` | Bootstrap, content import, and optional synthetic demo data. | Python syntax and lint |
| `backend/nyx4r4/soar.py` | Typed run engine. Corrected request receipts, explicit approval and preview flags. | Python syntax and lint |
| `backend/nyx4r4/syslog.py` | Optional UDP and TCP syslog. NYX4R4_SYSLOG_SOURCES is a JSON IP-to-tenant-ID map. | Python syntax and lint |
| `backend/nyx4r4/ueba.py` | Behavioural analytics (UEBA-lite). | Python syntax and lint |
| `backend/nyx4r4/updater.py` | Optional update checks against GitHub releases and SHA-256 helpers. | Python syntax and lint |

## deploy

| Path | Purpose or stated scope | Check |
|---|---|---|
| `deploy/hybrid-tls.cnf` | Optional TLS example. Requires a compatible provider. | Source or configuration |
| `deploy/install-from-github.sh` | Repository installation helper | Source or configuration |
| `deploy/make_offline_bundle.sh` | Build offline archive from staged dependencies | Source or configuration |
| `deploy/nginx.conf.example` | Reverse proxy example | Source or configuration |
| `deploy/nyx4r4-backup.service` | Run backup job | Source or configuration |
| `deploy/nyx4r4-backup.timer` | Schedule backup job | Source or configuration |
| `deploy/nyx4r4.initd` | SysV startup script | Source or configuration |
| `deploy/nyx4r4.openrc` | OpenRC startup script | Source or configuration |
| `deploy/nyx4r4.service` | systemd service definition | Source or configuration |
| `deploy/setup-ai.sh` | Optional model setup | Source or configuration |

## detections

| Path | Purpose or stated scope | Check |
|---|---|---|
| `detections/nyx-1001-bruteforce.yml` | Repeated authentication failures for one account · medium | Rule validation and synthetic replay |
| `detections/nyx-1002-shell-download-execute.yml` | Shell downloads and executes remote content · high | Rule validation and synthetic replay |
| `detections/nyx-1003-credential-dumping.yml` | Credential dumping tool or LSASS access · critical | Rule validation and synthetic replay |
| `detections/nyx-1004-encoded-powershell.yml` | PowerShell with encoded or hidden arguments · high | Rule validation and synthetic replay |
| `detections/nyx-1005-auth-failures-source.yml` | Many accounts fail from one source address · high | Rule validation and synthetic replay |
| `detections/nyx-1006-new-account.yml` | Local account created · medium | Rule validation and synthetic replay |
| `detections/nyx-1007-honeytoken.yml` | Honeytoken or canary was accessed · high | Rule validation and synthetic replay |
| `detections/nyx-1008-critical-file-change.yml` | Critical system file changed · high | Rule validation and synthetic replay |
| `detections/nyx-1009-shadow-ai.yml` | Endpoint contacted an unapproved AI service · medium | Rule validation and synthetic replay |
| `detections/nyx-1010-discovery-burst.yml` | Discovery commands run in a burst · medium | Rule validation and synthetic replay |
| `detections/nyx-1011-ransomware-file-burst.yml` | Rapid file modification burst · high | Rule validation and synthetic replay |
| `detections/nyx-1012-ai-tool-abuse.yml` | AI agent called a sensitive tool · high | Rule validation and synthetic replay |
| `detections/nyx-1013-failures-then-success.yml` | Successful login after a failed attempt · high | Rule validation and synthetic replay |
| `detections/nyx-1014-public-bucket.yml` | Cloud storage ACL made public · high | Rule validation and synthetic replay |
| `detections/nyx-1015-usb-insert.yml` | Removable media connected · low | Rule validation and synthetic replay |
| `detections/nyx-1016-mcp-change.yml` | MCP server or tool definition changed · high | Rule validation and synthetic replay |
| `detections/nyx-1017-mass-delete.yml` | Mass deletion or backup removal · critical | Rule validation and synthetic replay |
| `detections/nyx-1018-aws-key-in-command.yml` | Cloud access key used in a command line · high | Rule validation and synthetic replay |
| `detections/nyx-1019-remote-access-service-exposed.yml` | Remote-access service exposed on a host · medium | Rule validation and synthetic replay |
| `detections/nyx-1020-ids-high-severity-alert.yml` | IDS reported a high-severity signature · high | Rule validation and synthetic replay |
| `detections/nyx-1021-binary-injection-apis.yml` | Binary imports injection or download APIs · high | Rule validation and synthetic replay |
| `detections/nyx-1022-exploitation-framework-activity.yml` | Exploitation framework activity in a log · high | Rule validation and synthetic replay |
| `detections/nyx-1023-sandbox-malicious.yml` | Sandbox marked a sample as malicious or suspicious · high | Rule validation and synthetic replay |
| `detections/nyx-1024-av-malware-detection.yml` | Antivirus or YARA reported malware · high | Rule validation and synthetic replay |
| `detections/nyx-1025-critical-vulnerability.yml` | Critical vulnerability found by OpenVAS · high | Rule validation and synthetic replay |
| `detections/nyx-1026-hids-high-alert.yml` | Host intrusion detection raised a high-level alert · high | Rule validation and synthetic replay |
| `detections/nyx-1027-honeypot-interaction.yml` | Built-in honeypot was touched · high | Rule validation and synthetic replay |
| `detections/nyx-1028-ai-guardrail.yml` | AI guardrail blocked a call or output · high | Rule validation and synthetic replay |
| `detections/nyx-1029-network-beacon.yml` | Possible C2 beaconing detected · high | Rule validation and synthetic replay |
| `detections/nyx-1030-network-scan.yml` | Network port scan pattern detected · medium | Rule validation and synthetic replay |
| `detections/nyx-1031-dns-tunnel.yml` | Possible DNS tunneling or DGA domain · high | Rule validation and synthetic replay |
| `detections/nyx-1032-data-exfil.yml` | Large outbound data transfer detected · high | Rule validation and synthetic replay |
| `detections/nyx-1033-email-threat.yml` | Email security check found a threat · high | Rule validation and synthetic replay |
| `detections/nyx-1034-zero-trust-deny.yml` | Zero-trust policy denied access · high | Rule validation and synthetic replay |
| `detections/nyx-1035-payment-threat.yml` | Suspicious payment gateway event · high | Rule validation and synthetic replay |
| `detections/nyx-1036-erp-threat.yml` | Suspicious ERP activity · high | Rule validation and synthetic replay |
| `detections/nyx-1037-exposure-found.yml` | Employee or asset exposure found · medium | Rule validation and synthetic replay |
| `detections/nyx-1038-mcp-deviation.yml` | MCP key behavior changed · medium | Rule validation and synthetic replay |

## Root

| Path | Purpose or stated scope | Check |
|---|---|---|
| `docker-compose.yml` | Local single-node compose configuration | Source or configuration |

## docs

| Path | Purpose or stated scope | Check |
|---|---|---|
| `docs/.nojekyll` | Serve static content directly | Source or configuration |
| `docs/.well-known/security.txt` | Security reporting contacts | Source or configuration |
| `docs/CLAIM_VERIFICATION.md` | NYXARA claim register | Document scope |
| `docs/FEATURE_VERIFICATION.md` | 1.3 feature checks | Document scope |
| `docs/FILE_AUDIT.md` | Index of repository scope and evidence. | Document scope |
| `docs/FINAL_AUDIT_NOTES.md` | Branch corrections and deployment caveats. | Document scope |
| `docs/PRESENTATION_UPDATE_NOTES.md` | Presentation update · 1.4.0 | Document scope |
| `docs/RAVXOR_NYXARA_FINAL_PASS_REPORT.md` | NYXARA 1.4.0 verification record | Document scope |
| `docs/RAVXOR_NYXARA_RECHECK_REPORT.md` | NYXARA 1.3.1 · Maintainer and release recheck | Document scope |
| `docs/SECURITY_REVIEW.md` | 1.3 focused security review | Document scope |
| `docs/SETUP-GUIDE.md` | Clarified interactive password display and signed script option. | Document scope |
| `docs/VERIFICATION.md` | Verification matrix · 1.5.1 | Document scope |
| `docs/administration.md` | Expanded role matrix and corrected enrollment grants against models.py. | Document scope |
| `docs/adr/0001-competitive-gap.md` | ADR 0001 — Competitive gap analysis and differentiators | Historical decision |
| `docs/adr/0002-technology-stack.md` | ADR 0002 — Technology stack choices | Historical decision |
| `docs/adr/0003-production-boundaries.md` | ADR 0003 — NYXARA production boundaries | Historical decision |
| `docs/adr/0004-defensive-controls.md` | ADR 0004 · Local evidence and bounded response | Historical decision |
| `docs/adr/0005-replay.md` | ADR 0005 · Validate imported rules before activation | Historical decision |
| `docs/adr/0006-behavior.md` | ADR 0006 · Behavioral review and evidence | Historical decision |
| `docs/adr/0007-maintainers.md` | ADR 0007 · Maintainers and access | Historical decision |
| `docs/adr/0008-deployment.md` | ADR 0008 · Deployment and detection validation | Historical decision |
| `docs/ai-automation.md` | AI operations and inventory | Document scope |
| `docs/ai-security.md` | AI and MCP security | Document scope |
| `docs/api.md` | Verified path references against 168 schema paths. Corrected authentication and receipt semantics. | Document scope |
| `docs/architecture.md` | Removed expired target versions for proposed data stores and high availability. | Document scope |
| `docs/assets/ai-review.png` | ai review console screenshot | PNG 1440 × 920 |
| `docs/assets/alerts.png` | alerts console screenshot | PNG 1440 × 920 |
| `docs/assets/console.png` | console console screenshot | PNG 1440 × 920 |
| `docs/assets/coverage.png` | coverage console screenshot | PNG 1440 × 920 |
| `docs/assets/flow.svg` | flow vector graphic | Asset inventory |
| `docs/assets/fusion.png` | fusion console screenshot | PNG 1440 × 920 |
| `docs/assets/mark.svg` | mark vector graphic | Asset inventory |
| `docs/assets/network.png` | network console screenshot | PNG 1440 × 920 |
| `docs/assets/overview.png` | overview console screenshot | PNG 1440 × 920 |
| `docs/assets/replay.png` | replay console screenshot | PNG 1440 × 920 |
| `docs/assets/triage.png` | triage console screenshot | PNG 1440 × 920 |
| `docs/assets/wordmark.svg` | wordmark vector graphic | Asset inventory |
| `docs/banking-compliance.md` | Bangladesh Bank ICT Security Guidelines: mapping in NYXARA | Document scope |
| `docs/ca-install.md` | Install the NYXARA certificate in browsers | Document scope |
| `docs/competitive-analysis.md` | What the analyst can verify | Document scope |
| `docs/deception.md` | Defensive canaries | Document scope |
| `docs/defense.md` | Defense, zero trust, and layered monitoring | Document scope |
| `docs/detection-guide.md` | Detection guide | Document scope |
| `docs/detection-validation.md` | Validate a detection locally | Document scope |
| `docs/enterprise.md` | Site acceptance and recovery | Document scope |
| `docs/fusion.md` | Fusion Center operator guide | Document scope |
| `docs/index.html` | Public console tour, capacity estimator and FAQ. Corrected response scope. | Source or configuration |
| `docs/installation.md` | Installation guide | Document scope |
| `docs/mcp.md` | AI agent access with MCP | Document scope |
| `docs/osint.md` | OSINT, social media, dark web, and breach checks | Document scope |
| `docs/pqc.md` | Cryptographic migration boundaries | Document scope |
| `docs/production-review.md` | NYXARA 1.1 development review | Document scope |
| `docs/robots.txt` | Crawler instructions | Source or configuration |
| `docs/runbooks/backup-restore.md` | Runbook: backup and restore | Document scope |
| `docs/runbooks/hardening.md` | Runbook: hardening checklist | Document scope |
| `docs/runbooks/incident-response.md` | Requires independent endpoint verification after a local tag. | Document scope |
| `docs/runbooks/restore-access.md` | Runbook: restore administrator access | Document scope |
| `docs/runbooks/upgrade.md` | Runbook: upgrade and rollback | Document scope |
| `docs/sitemap.xml` | Public site discovery | Source or configuration |
| `docs/soar-guide.md` | All 13 step sequences and approval points checked against YAML and handler metadata. | Document scope |
| `docs/syslog.md` | Syslog ingestion | Document scope |
| `docs/third-party.md` | Source and license register | Document scope |
| `docs/threat-model.md` | Threat model | Document scope |
| `docs/tool-integrations.md` | Tool integrations and artifact analysis | Document scope |
| `docs/troubleshooting.md` | Troubleshooting | Document scope |
| `docs/user-manual.md` | Moved agent generation instructions from login to authenticated Agents. | Document scope |

## frontend

| Path | Purpose or stated scope | Check |
|---|---|---|
| `frontend/README.md` | Console assets: served by FastAPI from /static. No build step. | Document scope |
| `frontend/app.js` | Session, navigation, onboarding and shared console controls | Node syntax and Chromium smoke test |
| `frontend/brand/favicon.ico` | favicon site icon | Asset inventory |
| `frontend/brand/fonts/DejaVu-Licence.txt` | Bundled font license | Source or configuration |
| `frontend/brand/fonts/DejaVuSansMono.ttf` | DejaVuSansMono font | Asset inventory |
| `frontend/brand/fonts/OFL.txt` | Bundled font license | Source or configuration |
| `frontend/brand/fonts/SpaceGrotesk_400Regular.ttf` | SpaceGrotesk_400Regular font | Asset inventory |
| `frontend/brand/fonts/SpaceGrotesk_700Bold.ttf` | SpaceGrotesk_700Bold font | Asset inventory |
| `frontend/brand/mark.svg` | mark vector graphic | Asset inventory |
| `frontend/brand/signature.svg` | signature vector graphic | Asset inventory |
| `frontend/brand/wordmark-white.svg` | wordmark white vector graphic | Asset inventory |
| `frontend/brand/wordmark.svg` | wordmark vector graphic | Asset inventory |
| `frontend/index.html` | Console shell | Source or configuration |
| `frontend/styles.css` | Console styles and contrast preferences | Source or configuration |
| `frontend/views2.js` | Console views · assets, identities, intel, hunt, detections, soar, ai, dlp, behavior, artifacts | Node syntax and Chromium smoke test |
| `frontend/views3.js` | Console views · agents, coverage, deception, compliance, reports, users, audit, settings, help | Node syntax and Chromium smoke test |
| `frontend/views4.js` | Console views · network, honeypot | Node syntax and Chromium smoke test |
| `frontend/views5.js` | Console views · defense, exposure and AI automation | Node syntax and Chromium smoke test |

## Root

| Path | Purpose or stated scope | Check |
|---|---|---|
| `install.sh` | Linux profile selection and service installation | Source or configuration |

## playbooks

| Path | Purpose or stated scope | Check |
|---|---|---|
| `playbooks/pb-ai-policy-violation.yml` | create_case → generate_report → notify | Step order and action catalog |
| `playbooks/pb-bruteforce-response.yml` | lookup_identity → block_indicator → disable_user → notify | Step order and action catalog |
| `playbooks/pb-cloud.yml` | create_case → notify | Step order and action catalog |
| `playbooks/pb-credential.yml` | create_case → notify | Step order and action catalog |
| `playbooks/pb-exfiltration.yml` | create_case → notify | Step order and action catalog |
| `playbooks/pb-honeytoken.yml` | lookup_asset → create_case → collect_artifact | Step order and action catalog |
| `playbooks/pb-malware-containment.yml` | lookup_asset → isolate_host → collect_artifact → create_case | Step order and action catalog |
| `playbooks/pb-mcp.yml` | create_case → notify | Step order and action catalog |
| `playbooks/pb-phishing-triage.yml` | enrich_indicator → create_case → notify | Step order and action catalog |
| `playbooks/pb-ransomware.yml` | create_case → notify | Step order and action catalog |
| `playbooks/pb-shadow-ai.yml` | create_case → notify | Step order and action catalog |
| `playbooks/pb-travel.yml` | create_case → notify | Step order and action catalog |
| `playbooks/pb-vuln-prioritization.yml` | lookup_asset → create_case → notify | Step order and action catalog |

## Root

| Path | Purpose or stated scope | Check |
|---|---|---|
| `requirements.txt` | Pinned Python runtime dependencies | Source or configuration |

## tests

| Path | Purpose or stated scope | Check |
|---|---|---|
| `tests/conftest.py` | Shared fixtures: each test gets a fresh database, tenant, and admin session. | Python syntax and lint |
| `tests/test_admin_integrity.py` | Tests include invalid retention cannot rename or suspend, settings and user audits minimize values | pytest suite |
| `tests/test_ai_automation.py` | Tests include ai automation default detect mode, ai automation protect mode requires approval | pytest suite |
| `tests/test_console_workflows.py` | Tests include recovery consumption is shared between endpoints, failed session creation rolls back mfa | pytest suite |
| `tests/test_dashboard_health.py` | Tests include fleet health, telemetry visibility, alert ownership and pages | pytest suite |
| `tests/test_defense_features.py` | Tests include honeypot scenarios and auto block, zero trust assets and osi | pytest suite |
| `tests/test_deployment.py` | Tests include reachability preflight, installer signature and scope, agent bundle requires session | pytest suite |
| `tests/test_enterprise.py` | Tests include untrusted context, kill switch keeps detection, canaries, ot passive | pytest suite |
| `tests/test_features.py` | Tests include ueba new source ip, ueba off hours and dormant, ueba multi host fanout | pytest suite |
| `tests/test_fusion.py` | Tests include log hints, formats, archive policy, team metrics and intel | pytest suite |
| `tests/test_mcp.py` | Tests include mcp requires scoped key, mcp initialize and tools list, mcp notification returns 202 | pytest suite |
| `tests/test_nyxara.py` | Tests include capacity, triage preview, default mfa blocks password only sessions | pytest suite |
| `tests/test_platform.py` | Tests include bootstrap creates admin and content, login forces password change and policy | pytest suite |
| `tests/test_polish.py` | Tests include inert evaluation, behavior queue, grouped evidence, provider scope, console osint routes | pytest suite |
| `tests/test_quality.py` | Tests include replay every rule, translate, artifact boundary, profiles, visibility, display | pytest suite |
| `tests/test_release_safety.py` | Tests include setup rejects incomplete password and rolls back | pytest suite |
| `tests/test_security_audit.py` | Tests include hunt rejects sql injection and bad numbers | pytest suite |
| `tests/test_syslog.py` | Tests include 3164, 5424, malformed, unknown oversize and queue overflow, udp tcp ingestion and audit | pytest suite |
| `tests/test_tool_parsers.py` | Tests include tool registry covers requested tools, wireshark text and csv, snort fast and json | pytest suite |
| `tests/test_transport.py` | Tests include credential transport, mcp never disables verification, xml restrictions | pytest suite |
| `tests/test_v1_features.py` | Tests include network settings and allowlist, public network info | pytest suite |

## tools

| Path | Purpose or stated scope | Check |
|---|---|---|
| `tools/doctor.py` | RAVXOR NYXARA self-check. Read-only: reports problems, changes nothing. | Python syntax and lint |
| `tools/export_mcp.py` | Write canonical tool definitions including authorization scopes to stdout. | Python syntax and lint |
| `tools/screenshot_check.py` | Developer check: screenshot a console page with an injected session cookie. | Python syntax and lint |
| `tools/security_gate.sh` | CI lint and security checks | Source or configuration |
| `tools/sigma_convert.py` | Offline Sigma subset audit. Draft output is explicit and never activated. | Python syntax and lint |
| `tools/stage_tenant.py` | Create an offline, single-tenant staging set from a restored SQLite snapshot. | Python syntax and lint |
| `tools/update.py` | Optional NYXARA updater: check GitHub, ask for SHA256, verify, then apply. | Python syntax and lint |
| `tools/validate_content.py` | Validate bundled rules, playbooks, and internal documentation links. | Python syntax and lint |

## Root

| Path | Purpose or stated scope | Check |
|---|---|---|
| `uninstall.sh` | Linux service removal | Source or configuration |

## New in 1.5

| Path | Purpose | Check |
|---|---|---|
| `backend/nyx4r4/watch.py` | Tenant monitoring and filters | See FINAL_RECHECK_REPORT.md |
| `docs/FINAL_RECHECK_REPORT.md` | FINAL RECHECK REPORT | See FINAL_RECHECK_REPORT.md |
| `docs/README.md` | Operator hub | See FINAL_RECHECK_REPORT.md |
| `docs/adr/0009-portable-monitoring.md` | 0009-portable-monitoring | See FINAL_RECHECK_REPORT.md |
| `frontend/monitoring.js` | Console controls | See FINAL_RECHECK_REPORT.md |
| `tests/test_monitoring.py` | Monitoring regression suite | See FINAL_RECHECK_REPORT.md |

## New in 1.5.1

| Path | Purpose | Check |
|---|---|---|
| `docs/MASTER_CHECKLIST.md` | Requirements and scenario evidence | Local test results |
| `docs/FINAL_VERIFICATION_REPORT.md` | Verification and limitations | Release checks |
| `docs/adr/0010-evidence-boundaries.md` | Detection, import and report decisions | Source review |
| `tests/test_master.py` | Release regression cases | pytest |

## Patch 1.5.2

| Path | Purpose | Check |
|---|---|---|
| `docs/FINAL_CLEANUP_REPORT.md` | History review and report export checks | Local suite and GitHub workflows |
