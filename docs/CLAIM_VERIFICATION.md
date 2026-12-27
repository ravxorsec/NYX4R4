# NYXARA claim register

The original baseline was 89e3423. See [branch corrections](FINAL_AUDIT_NOTES.md) for changes since 1.4.0. The [README](../README.md), [project page](index.html) and guides repeat some claims. Each row groups one capability and its limits. R means README and W means the public website, including its FAQ and structured metadata. Guide names are relative to this directory.

**Verified working** means the stated behavior has local evidence. **Partially working** identifies a narrower implementation or an unverified environment. **Not present** identifies a boundary or proposal. The original review covered 303 tests. The [main checklist](MASTER_CHECKLIST.md) includes 348 cases. See [release verification](FINAL_CLEANUP_REPORT.md) for deployment evidence. File references below point to [backend modules](../backend/nyx4r4) or tests. Static inspection does not prove interoperability with a live provider.

| Claim | Where stated | Status | Evidence and boundary |
|---|---|---|---|
| One FastAPI service with SQLite and a browser console | R, W, architecture, api | Verified working | app.py, db.py, test_console_workflows.py |
| Install on Linux with loopback, TLS and a first-login password file | R, W, installation, SETUP-GUIDE | Verified working | install.sh, test_polish.py, [container results](RAVXOR_NYXARA_RECHECK_REPORT.md). Four container installs, no host boot guarantee |
| Distribution and Windows coverage | W, installation, troubleshooting | Partially working | Linux installer branches exist. Windows server use depends on WSL2 or containers. No native server installer |
| Offline installation with local wheels | R, W, installation, enterprise, manual §6 | Verified working | Disconnected Debian check in release report, amd64 Python 3.12 bundle. Pre-stage OS packages |
| Zero outbound traffic in any configuration | W FAQ, manual §§1, 6, 36 | Not present | config.py and maintenance.py enable scheduled update checks by default online. Model and provider use depends on settings |
| Setup, passwords, TOTP and recovery codes | R, W, administration, runbooks/restore-access | Verified working | test_nyxara.py, test_release_safety.py. Anonymous setup state withholds organization details |
| Tenant filters, scoped keys, quotas and 13 roles | R, W, api, enterprise | Verified working | test_enterprise.py, test_security_audit.py. Application-layer controls on a shared database |
| LAN allowlist, certificate download and browser guidance | R, W, ca-install, runbooks/hardening | Partially working | test_v1_features.py, test_defense_features.py. Operators must verify trust on each client |
| Agent enrollment, static or dynamic address and onboarding | R, W, SETUP-GUIDE, manual §10 | Verified working | routes_v1.py, onboarding.py, test_v1_features.py. Single-use enrollment and subsequent bearer credentials |
| Agent collection, heartbeat, local retry buffer and native fallbacks | R, W, architecture | Partially working | [Python agent](../agent/nyx4r4_agent.py), test_transport.py. OS permissions and bounded storage limit coverage and delivery |
| Rotating agent mTLS and signed fleet upgrades | Roadmap, threat-model | Not present | [Transport boundaries](VERIFICATION.md). A download digest does not authenticate a device |
| Authenticated API intake and raw event storage | R, W, api, architecture | Verified working | pipeline.py, test_nyxara.py. Stored event records remain subject to retention |
| UDP and TCP syslog, sender mapping, size limits and drop counters | R, W, syslog | Verified working | test_syslog.py. IP mapping alone cannot authenticate senders |
| Normalization, field extraction and entity enrichment | R, W, fusion, manual §§11–13 | Partially working | log_profiles.py, test_quality.py, test_fusion.py. Selected aliases and formats, no complete ECS or OCSF implementation |
| 31 artifact profiles, detection hints, CLI, API and import folder | R, W, tool-integrations | Verified working | parsers.py, autoimport.py, test_tool_parsers.py. Single-tenant folder only. HTTP and MCP imports share API quotas. Confirm ambiguous matches manually |
| Direct vendor scans and native cloud collection | R, W, manual §12, roadmap | Not present | Forward events or import captured output. The importer does not execute vendor tools |
| 265 bundled rules, replay, thresholds, sequences and rule tests | R, W, detection-guide | Verified working | test_quality.py exercises bundled YAML. detection.py implements a Sigma subset. Synthetic scores apply to fixture inputs |
| Risk factors, grouping, suppressions and source health | R, W, fusion | Verified working | risk.py, pipeline.py, test_polish.py, test_quality.py. Confidence is a rule input, not measured field precision |
| Six account and host behavior checks | R, W, manual §39 | Verified working | ueba.py, test_features.py. Requires relevant history and identifiers |
| Process, script, entropy, API order, sandbox, mail and session observations | R, W, FEATURE_VERIFICATION | Verified working | behavior.py and test_polish.py use thirteen positive and thirteen negative observations |
| Malware sandbox execution, deepfake classification and AI authorship | W, FEATURE_VERIFICATION | Not present | Signals depend on supplied fields. The console evaluates inert examples |
| Structured hunts, saved searches and asset or identity pivots | R, W, manual §§15–17 | Verified working | routes_ops.py, pipeline.py, test_security_audit.py. Queries use local data |
| Ownership, case tasks, timeline, evidence references and hashes | R, W, runbooks/incident-response | Verified working | test_console_workflows.py, test_polish.py, test_admin_integrity.py |
| Fusion Center routing, escalation, storage and response metrics | R, W, fusion | Verified working | fusion.py, test_fusion.py. Rate estimates depend on analyst labels and recorded times |
| 113 playbooks (44 workflow families), typed steps, dry runs and independent approval | R, W, soar-guide | Verified working | test_quality.py exercises every local workflow.  soar.py, test_nyxara.py, test_ai_automation.py. Approval applies to high-impact steps |
| Blocking, isolation and disabling identities | R, W, defense, soar-guide | Partially working | soar.py and defense.py update NYXARA records and local policy. An asset tag does not disconnect a device |
| Remote file quarantine, artifact retrieval or firewall enforcement | R, W, soar-guide | Not present | Release 1.4.0 can say queued. On main, request-only steps explicitly report that no delivery or queueing occurred. The bundled agent has no executor for those requests |
| Flow indicators, IDS checks, email rules, posture and zero trust | R, W, defense | Verified working | network_monitor.py, test_v1_features.py, test_defense_features.py. No packet capture or inline appliance |
| Honeypot and canary events | R, W, deception, defense | Verified working | canary.py, honeypot.py, test_enterprise.py, test_defense_features.py. Single-tenant public route, scoped canaries and policy-dependent cases. Training skips the decoy responder |
| OT inventory, passive monitoring and device guidance | R, W, enterprise, fusion | Partially working | Asset tags and forwarded observations only. No direct controller support or industrial safety validation |
| Payment and ERP integrations | R, W, defense | Partially working | test_defense_features.py verifies forwarded webhook data. No direct payment processing or ERP synchronization |
| Exposure checks, social visibility and breach records | R, W, osint | Partially working | test_polish.py and defense.py verify scope and local checks. Public profiles and HIBP require opt-in. Other key fields do not establish live access |
| Imported indicators and threat intelligence lookup | R, W, fusion, manual §17 | Partially working | test_features.py and test_fusion.py. External results depend on configuration, connectivity and provider coverage |
| DLP classification and file-type policy | R, W, manual §23 | Partially working | guardrail.py and routes_v1.py. Text classification and filename rules do not inspect arbitrary file contents |
| AI inventory, guardrails, server registration and tool policy | R, W, ai-security | Verified working | guardrail.py, mcp_policy.py, test_enterprise.py. Pattern matching can miss attacks. Calls outside NYXARA are invisible |
| Eight MCP tools, scoped keys and stdio bridge | R, W, mcp, api | Verified working | mcp.py, test_mcp.py. Installer option issues read-only credentials. Imports require write scope. Local templates follow TLS and port settings |
| Optional Ollama explanations, summaries, drafts and hunt assistance | R, W, ai-security | Partially working | ai_runtime.py and test_features.py cover fallback. A live model and its answer quality were not validated |
| Detect recommendations and Protect proposals | R, W, ai-automation | Verified working | test_ai_automation.py, test_polish.py. Protect can open cases. Model text cannot execute a response |
| Full report downloads | R, W, api | Verified working | [Report tests](../tests/test_master.py) cover ten kinds in four formats, digest and audit records, tenant isolation and missing or linked files. |
| Reports, CSV, event stream and console display preferences | R, W, manual §§9, 29, 39 | Verified working | reports.py, test_features.py, test_quality.py. Reconnect behavior under sustained load remains unmeasured |
| Backups, archive placement, retention, session revocation and health | R, W, administration, runbooks/backup-restore | Verified working | backups.py, maintenance.py, test_features.py, test_release_safety.py. Verify timers and practice restoration locally |
| Release digests and signed checksum index | R, W, runbooks/upgrade | Verified working | [Release evidence](RAVXOR_NYXARA_RECHECK_REPORT.md). No autonomous signed binary rollout |
| Audit integrity and control mapping | R, W, banking-compliance, threat-model, SECURITY_REVIEW | Verified working | security.py, compliance.py, test_defense_features.py. Hash chains detect changes within their trust boundary. Mappings provide no certification |
| Coverage and checklist | R, W, detection-validation | Verified working | test_deployment.py, console walkthrough |
| Signed agent scripts and native executables | installation, api | Partially working | Script generation and signature tests. No Windows executable or native macOS verification. |
| Hybrid TLS and post-quantum signing | R, W, pqc | Partially working | Optional [OpenSSL profile](../deploy/hybrid-tls.cnf) requires compatible peers. ML-DSA and SLH-DSA signing remain proposals |
| Distributed storage, HA and guaranteed throughput | R, W, enterprise, production-review, competitive-analysis | Not present | SQLite evaluation only. Planning assumptions and the historical benchmark in VERIFICATION.md are not capacity promises |
| EPS, hot and cold storage calculator and compatibility hints | W, fusion | Verified working | [Page formulas](index.html) use entered values and preset guidance. No host discovery or benchmarking |
| Two maintainers and common repository URL | R, W, CONTRIBUTING | Verified working | [Access record](adr/0007-maintainers.md). Project credit does not confer identical GitHub privileges |

[Decision records](adr), [source references](third-party.md), [historical releases](../CHANGELOG.md) and the [roadmap](../ROADMAP.md) explain design choices and future work. They are not a list of current product guarantees.

## 1.5.0 additions

| Claim | Source | Result | Evidence and scope |
|---|---|---|---|
| Portable enrollment | installation | Verified for enrollment | tests/test_deployment.py and native Windows CI. Provisioning and service startup require a separate host check. |
| Host monitoring, file selections, event filters | operator hub and README | Verified with fixtures | tests/test_monitoring.py. Endpoint allowlist and heartbeat required. |
| Framework gaps and hierarchy | site and operator hub | Partial | frontend/monitoring.js and browser walkthrough. Site grouping and selected evidence only. |
| Repeat alarm | operator hub | Partial | Browser setting checked. Audibility depends on the browser and sound switch. |
| Training restrictions | operator hub | Verified for built-in controls | tests/test_monitoring.py checks all five deployment profiles. |
| Additional feed formats and tier selection | installation and provider list | Verified with fixtures | tests/test_monitoring.py. No provider availability or host model performance guarantee. |

## Passive signal review on main

[Acceptance notes](CAPABILITY_AND_PRESENTATION_REPORT.md) map the new presentation topics to [signal fixtures](../tests/test_signals.py) and [provenance gates](../tests/test_provenance.py). The library counts exclude runtime signal handlers. The public Demo remains a synthetic guided example.
