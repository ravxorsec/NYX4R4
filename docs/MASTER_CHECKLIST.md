# Master checklist · 1.5.2

This is a consolidated register of requirements recoverable from the supplied passes, ADRs and reports. Repeated requests share one entry. A later safety or scope decision takes precedence. The scenario appendix expands test modules into individual acceptance checks. Parameter variations share a row with the execution count.

**Verified working** covers only the stated scope in this build. **Missing** includes absent features, excluded or superseded requests and missing current evidence. **Broken** means an observed failure that remains after the run. A successful smoke check cannot establish complete subsystem coverage. [Release checks](FINAL_CLEANUP_REPORT.md) cover 1.5.2. [Earlier measurements](FINAL_VERIFICATION_REPORT.md) cover 1.5.1.

## Architecture and release

| Requirement | Status | Check or limitation |
|---|---|---|
| Single-node Python API and SQLite web console | verified working | [Tests](../tests/test_platform.py) · scenario names below |
| Tenant-aware CPU and memory limited separately deployable services | missing | single process, no service-by-service deployment |
| PostgreSQL migration with bidirectional verification | missing | SQLite persistence only |
| ClickHouse or OpenSearch event tier | missing | no event store adapter |
| Durable stream bus with replay and acknowledgments | missing | no broker adapter |
| HA cluster, rolling failover and measured recovery objectives | missing | no replicated control plane or failover lab |
| Helm, split-node and production Kubernetes install | missing | no verified cluster environment |
| Commercial scale SLOs and independently measured performance | missing | no representative workload |
| Offline Linux amd64 Python 3.12 bundle | verified working | Training installed with checksummed wheels and networking disabled |
| Upgrade and rollback preserving a synthetic record | verified working | 1.5.1 to 1.5.2 and back in disposable containers, with a synthetic event, report and database integrity check |
| Supported distro matrix including upgrades and rollback | missing | A single container base cannot establish parity across all requested OS versions |
| Fresh offline installs across all six profiles | verified working | Linux amd64 Python 3.12 with only loopback. Each profile returned HTTP 200 on healthz and readyz |
| On-prem pilot upgrade | verified working | Pre-upgrade SQLite backup passed integrity check. TLS, database and service checks passed. 136 runtime files matched the tag. |
| Interactive installer branding and quiet mode | verified working | [Tests](../tests/test_polish.py) · scenario names below |
| Training and five deployment profiles | verified working | [Tests](../tests/test_deployment.py) · scenario names below |
| Feature presets and reconfiguration | verified working | [Tests](../tests/test_deployment.py) · scenario names below |
| TLS and bind choices | verified working | [Tests](../tests/test_deployment.py) · scenario names below |
| One-time password on an interactive terminal | verified working | Disposable terminal compared printed and protected values without recording either |
| Local model tier selection | verified working | [Tests](../tests/test_monitoring.py) · scenario names below |
| Provision all model tiers without internet | missing | model weights absent |
| System status checks | verified working | 17/17 isolated checks and 18/18 on the TLS pilot |
| Backup integrity and recovery | verified working | [Tests](../tests/test_enterprise.py) · scenario names below |
| Signed atomic fleet updates with rollback | missing | release checksum verification only |
| PQC hybrid TLS and PQ signing end to end | missing | runtime capability dependent, no PQ signing chain |
| Apache-2.0 repository license and local credits | verified working | LICENSE, README and CODEOWNERS reviewed |
| Pinned Python runtime dependencies | verified working | 20 pinned Python wheels downloaded with hash checking |
| SBOM and attested checksums | verified working | [v1.5.2](https://github.com/ravxorsec/NYX4R4/releases/tag/v1.5.2) downloaded. Both CycloneDX inventories and all three archives matched SHA256SUMS. GitHub attestation verified for that index. |
| Independent external audit and certification | missing | external assessment required |

## Identity and safety

| Requirement | Status | Check or limitation |
|---|---|---|
| Password login and RBAC | verified working | [Tests](../tests/test_platform.py) · scenario names below |
| Tenant segregation | verified working | [Tests](../tests/test_security_audit.py) · scenario names below |
| Full role × route × tenant matrix | missing | targeted tests only |
| MFA and recovery | verified working | [Tests](../tests/test_platform.py) · scenario names below |
| Session and API-key validation | verified working | [Tests](../tests/test_security_audit.py) · scenario names below |
| OIDC federation, SAML and WebAuthn | missing | no verified identity-provider integration |
| Tenant quota checks and report tenant label | verified working | [Tests](../tests/test_enterprise.py) · scenario names below |
| External immutable audit anchor | missing | local hash chain only |
| Tamper detection | verified working | [Tests](../tests/test_platform.py) · scenario names below |
| Encrypted backups with proven disaster recovery times | missing | no independently timed DR drill |
| Equal GitHub admin permissions | missing | personal repo, GitHub API returned read for Pranto-Sec |
| Two named maintainers | verified working | LICENSE, README and CODEOWNERS reviewed |
| Exclude offensive execution and identity unmasking | verified working | Scoped to local replay, passive decoys and legacy mode restrictions exercised by test_platform and test_enterprise. No remote attack test. |
| Remove team-mode navigation | verified working | 29 ordinary console views. Coverage and local replay remain available. |

## Collection and investigation

| Requirement | Status | Check or limitation |
|---|---|---|
| Linux and PowerShell execution against a test server on Linux | verified working | [Tests](../tests/test_deployment.py) · scenario names below |
| Native Windows unattended provisioning and persistence | missing | native CI covers enrollment only |
| Native signed Windows executable | missing | PowerShell with Python |
| macOS launch and fleet verification | missing | no macOS runner |
| One-use token, authorization and signed generator | verified working | [Tests](../tests/test_deployment.py) · scenario names below |
| Per-agent mTLS and certificate rotation | missing | bearer credential with TLS |
| Cross-platform process, DNS, registry, USB, FIM, software parity | missing | OS collectors vary, no full device lab |
| Agent retry queue and damaged record retention | verified working | [Tests](../tests/test_transport.py) · scenario names below |
| Syslog sockets, parsing, source isolation and queue bounds | verified working | [Tests](../tests/test_syslog.py) · scenario names below |
| Disk-backed guaranteed delivery for every source | missing | bounded memory queues may drop |
| Passive OT inventory | verified working | [Tests](../tests/test_enterprise.py) · scenario names below |
| Certified PLC, satellite, remote worker VPN and industrial device support | missing | passive fixtures only |
| Full native cloud and SaaS provider matrix | missing | artifact and API coverage only |
| All 31 artifact parser profiles | verified working | [Tests](../tests/test_tool_parsers.py) · scenario names below |
| Full EVTX and arbitrary unknown log interpretation | missing | no universal decoder |
| Complete ECS and OCSF bidirectional mapping | missing | field subset |
| Network monitoring | verified working | [Tests](../tests/test_v1_features.py) · scenario names below |
| Business integrations | verified working | [Tests](../tests/test_defense_features.py) · scenario names below |
| Hunting and saved queries | verified working | [Tests](../tests/test_features.py) · scenario names below |
| Lossless event preservation and WORM storage | missing | no WORM guarantee |

## Detection, response and AI

| Requirement | Status | Check or limitation |
|---|---|---|
| Rule replay and negative controls | verified working | [Tests](../tests/test_quality.py) · scenario names below |
| Behavioral AI-threat evaluation | verified working | [Tests](../tests/test_polish.py) · scenario names below |
| Risk, threshold, deduplication, sequence and suppression | verified working | [Tests](../tests/test_platform.py) · scenario names below |
| UEBA and novelty | verified working | [Tests](../tests/test_features.py) · scenario names below |
| Production false positive and false negative rates | missing | no representative labeled production events |
| Automatic AI authorship, deepfake and polymorphic malware attribution | missing | sensor summaries only |
| All SigmaHQ rules and full YARA equivalence | missing | bounded rule subset |
| Seasonal peer group ML | missing | deterministic checks |
| ATT&CK coverage | verified working | [Tests](../tests/test_quality.py) · scenario names below |
| Typed playbooks and approvals | verified working | [Tests](../tests/test_platform.py) · scenario names below |
| Require review of destructive actions | verified working | Approval and non-execution checks in test_platform and test_enterprise. Unattended destructive requests were superseded. |
| Remote firewall, EDR, NAC and actual file quarantine | missing | local actions and recorded requests only |
| Cases and evidence | verified working | [Tests](../tests/test_platform.py) · scenario names below |
| Live Jira, chat and mail notification delivery | missing | no live provider credentials |
| MCP and key scopes | verified working | [Tests](../tests/test_mcp.py) · scenario names below |
| Guardrails and deterministic AI fallback | verified working | [Tests](../tests/test_ai_automation.py) · scenario names below |
| Live model accuracy, drift and hosted backend parity | missing | no model endpoints available |
| Signed MCP tool manifest sandbox | missing | no verified execution sandbox |
| Deception and access metadata | verified working | [Tests](../tests/test_enterprise.py) · scenario names below |
| DNS canary resolver chain and geolocation | missing | no resolver or geolocation service |
| Public exposure workflows | verified working | [Tests](../tests/test_defense_features.py) · scenario names below |
| Live breach provider and consented employee monitoring | missing | no live employee data or provider credentials |
| Full STIX/TAXII, MISP, OpenCTI and retro-hunt sync | missing | selected formats only |
| Additional TI provider parsers | verified working | [Tests](../tests/test_monitoring.py) · scenario names below |
| Vulnerability inventory with live CVE, EPSS and KEV coverage | missing | no complete scanner and live feeds |
| Missing-group and extended process boundary tests | verified working | test_master.py |
| UTC offsets and historical IPs beyond 100 entries | verified working | test_master.py |
| Typed indicator matching and exposure expiry | verified working | test_master.py |
| Shared-folder scope and symlinks | verified working | test_master.py |
| Encoded guardrail and email masking | verified working | test_master.py |

## Operator workflows

| Requirement | Status | Check or limitation |
|---|---|---|
| Tenant policy API and Fusion view rendering | verified working | [Tests](../tests/test_monitoring.py) · scenario names below |
| Fusion Center workflows and KPIs | verified working | [Tests](../tests/test_fusion.py) · scenario names below |
| Host DLP path selection and bounded local checks | verified working | [Tests](../tests/test_monitoring.py) · scenario names below |
| Enterprise DLP enforcement across SaaS, browser and endpoint | missing | no universal content enforcement |
| Framework selection and host evidence | verified working | [Tests](../tests/test_monitoring.py) · scenario names below |
| Per-control automated compliance certification | missing | manual evidence still required |
| Training-only sample controls | verified working | [Tests](../tests/test_monitoring.py) · scenario names below |
| Critical host silence and service-event triggers | verified working | [Tests](../tests/test_monitoring.py) · scenario names below |
| Alarm sound on physical speakers and background tabs | missing | No hardware or background scheduling guarantee |
| Signed-out access denials | verified working | A separate Deployment instance denied eight unauthenticated API reads with HTTP 401 |
| Parser robustness smoke check | verified working | 200 generated Unicode records per artifact parser and 200 syslog inputs completed with valid results or controlled rejection |
| Shared alert and rule filters | verified working | [Tests](../tests/test_monitoring.py) · scenario names below |
| WCAG AA independent conformance | missing | no full screen reader audit |
| Complete bilingual and RTL console | missing | partial translations |
| Full GUI instant application without restart | missing | bind and service environment changes require restart |
| SSD and HDD migration and guaranteed storage capacity | missing | no additional hardware available |
| Markdown, HTML, CSV and JSON reporting | verified working | [Tests](../tests/test_platform.py) · scenario names below |
| PDF generation | missing | browser printing only |
| Documentation hub, public claims and project credits | verified working | LICENSE, README and CODEOWNERS reviewed |
| Live site images, controls and GitHub rendering | verified working | [Pages build](https://github.com/ravxorsec/NYX4R4/actions/runs/50629749115), byte comparison, four viewport widths, four README images and 47 public links |
| Historical workstation cleanup outside checkout | missing | outside current verification scope |
| Shift handover in four formats | verified working | test_master.py and Chromium |
| UTF-16 sample and unchanged-metadata DLP edits | verified working | test_master.py |
| Browser navigation across 29 pages | verified working | Training tenant in Chromium, report generation and filter reset |
| Third-party provider uptime and production telemetry | missing | No live customer keys or devices used |

## Scenario evidence

419 pytest executions on main, including ingestion and playbook library checks. Names identify local tests, including compatibility identifiers. A denial or rejected input is the expected result in negative tests.

| Scenario | Status | Test file | Runs |
|---|---|---|---:|
| audit failure rolls back | verified working | [test_admin_integrity](../tests/test_admin_integrity.py) | 1 |
| invalid lock time stays locked | verified working | [test_admin_integrity](../tests/test_admin_integrity.py) | 1 |
| invalid retention cannot rename or suspend | verified working | [test_admin_integrity](../tests/test_admin_integrity.py) | 6 |
| invalid session expiry fails closed | verified working | [test_admin_integrity](../tests/test_admin_integrity.py) | 2 |
| security admin cannot configure host path | verified working | [test_admin_integrity](../tests/test_admin_integrity.py) | 1 |
| session activity updates only current session | verified working | [test_admin_integrity](../tests/test_admin_integrity.py) | 1 |
| settings and user audits minimize values | verified working | [test_admin_integrity](../tests/test_admin_integrity.py) | 1 |
| setup scope and public privacy | verified working | [test_admin_integrity](../tests/test_admin_integrity.py) | 1 |
| switch does not allow home suspension | verified working | [test_admin_integrity](../tests/test_admin_integrity.py) | 1 |
| address exclusions | verified working | [test_ai_automation](../tests/test_ai_automation.py) | 1 |
| ai automation default detect mode | verified working | [test_ai_automation](../tests/test_ai_automation.py) | 1 |
| ai automation local only and threshold | verified working | [test_ai_automation](../tests/test_ai_automation.py) | 1 |
| ai automation optional model text is advisory | verified working | [test_ai_automation](../tests/test_ai_automation.py) | 1 |
| ai automation protect mode requires approval | verified working | [test_ai_automation](../tests/test_ai_automation.py) | 1 |
| ai automation validation and run | verified working | [test_ai_automation](../tests/test_ai_automation.py) | 1 |
| exact active block scope and renewal | verified working | [test_ai_automation](../tests/test_ai_automation.py) | 1 |
| independent actions and invalid runs | verified working | [test_ai_automation](../tests/test_ai_automation.py) | 1 |
| local guard precedes model and allows retry | verified working | [test_ai_automation](../tests/test_ai_automation.py) | 1 |
| model transport guards | verified working | [test_ai_automation](../tests/test_ai_automation.py) | 1 |
| failed session creation rolls back mfa | verified working | [test_console_workflows](../tests/test_console_workflows.py) | 1 |
| password change cancels pending challenges | verified working | [test_console_workflows](../tests/test_console_workflows.py) | 1 |
| recovery consumption is shared between endpoints | verified working | [test_console_workflows](../tests/test_console_workflows.py) | 1 |
| stream delivers all alerts with same timestamp | verified working | [test_console_workflows](../tests/test_console_workflows.py) | 1 |
| stream stops after revocation | verified working | [test_console_workflows](../tests/test_console_workflows.py) | 1 |
| totp rejects non ascii digits | verified working | [test_console_workflows](../tests/test_console_workflows.py) | 1 |
| alert ownership and pages | verified working | [test_dashboard_health](../tests/test_dashboard_health.py) | 1 |
| alert writes rollback on audit failure | verified working | [test_dashboard_health](../tests/test_dashboard_health.py) | 1 |
| fleet health | verified working | [test_dashboard_health](../tests/test_dashboard_health.py) | 1 |
| handoff and competing assignment | verified working | [test_dashboard_health](../tests/test_dashboard_health.py) | 1 |
| telemetry visibility | verified working | [test_dashboard_health](../tests/test_dashboard_health.py) | 1 |
| audit edge cases | verified working | [test_defense_features](../tests/test_defense_features.py) | 1 |
| ca certificate download and update helpers | verified working | [test_defense_features](../tests/test_defense_features.py) | 1 |
| Public decoy ownership, disable control, audit rollback and Training response | verified working | [test_defense_features](../tests/test_defense_features.py) | 3 |
| honeypot scenarios and auto block | verified working | [test_defense_features](../tests/test_defense_features.py) | 1 |
| ids ips block and email block | verified working | [test_defense_features](../tests/test_defense_features.py) | 1 |
| osint social breach darkweb and employee check | verified working | [test_defense_features](../tests/test_defense_features.py) | 1 |
| payment erp integrations and webhook | verified working | [test_defense_features](../tests/test_defense_features.py) | 1 |
| zero trust assets and osi | verified working | [test_defense_features](../tests/test_defense_features.py) | 1 |
| agent bundle requires session | verified working | [test_deployment](../tests/test_deployment.py) | 1 |
| connected case threshold | verified working | [test_deployment](../tests/test_deployment.py) | 1 |
| installer signature and scope | verified working | [test_deployment](../tests/test_deployment.py) | 3 |
| portable installers enroll over http | verified working | [test_deployment](../tests/test_deployment.py) | 1 |
| profile restrictions | verified working | [test_deployment](../tests/test_deployment.py) | 1 |
| reachability preflight | verified working | [test_deployment](../tests/test_deployment.py) | 5 |
| suggest only override | verified working | [test_deployment](../tests/test_deployment.py) | 1 |
| approval binds whole playbook | verified working | [test_enterprise](../tests/test_enterprise.py) | 1 |
| breach key stays on provider request | verified working | [test_enterprise](../tests/test_enterprise.py) | 1 |
| canaries | verified working | [test_enterprise](../tests/test_enterprise.py) | 1 |
| endpoint mapping | verified working | [test_enterprise](../tests/test_enterprise.py) | 1 |
| explicit review and request receipts | verified working | [test_enterprise](../tests/test_enterprise.py) | 1 |
| hunt guard and rule prefilter | verified working | [test_enterprise](../tests/test_enterprise.py) | 1 |
| kill switch keeps detection | verified working | [test_enterprise](../tests/test_enterprise.py) | 1 |
| mcp denials and manifest | verified working | [test_enterprise](../tests/test_enterprise.py) | 1 |
| model output suppressed | verified working | [test_enterprise](../tests/test_enterprise.py) | 1 |
| ot passive | verified working | [test_enterprise](../tests/test_enterprise.py) | 2 |
| preview survives successive approvals | verified working | [test_enterprise](../tests/test_enterprise.py) | 1 |
| quotas prevalidate and tenant audit | verified working | [test_enterprise](../tests/test_enterprise.py) | 1 |
| restore snapshot | verified working | [test_enterprise](../tests/test_enterprise.py) | 1 |
| role isolation matrix | verified working | [test_enterprise](../tests/test_enterprise.py) | 13 |
| suspended tenant | verified working | [test_enterprise](../tests/test_enterprise.py) | 1 |
| tenant export | verified working | [test_enterprise](../tests/test_enterprise.py) | 1 |
| untrusted context | verified working | [test_enterprise](../tests/test_enterprise.py) | 9 |
| ai model setting and rule draft fallback | verified working | [test_features](../tests/test_features.py) | 1 |
| ai status and deterministic fallback | verified working | [test_features](../tests/test_features.py) | 1 |
| artifact import endpoint | verified working | [test_features](../tests/test_features.py) | 1 |
| backup create list download and rbac | verified working | [test_features](../tests/test_features.py) | 1 |
| csv exports | verified working | [test_features](../tests/test_features.py) | 1 |
| head requests and red authorization revoke | verified working | [test_features](../tests/test_features.py) | 1 |
| indicator import json and csv | verified working | [test_features](../tests/test_features.py) | 1 |
| maintenance purges old events | verified working | [test_features](../tests/test_features.py) | 1 |
| parsers unit | verified working | [test_features](../tests/test_features.py) | 1 |
| sessions list and revoke | verified working | [test_features](../tests/test_features.py) | 1 |
| stream requires authentication | verified working | [test_features](../tests/test_features.py) | 1 |
| ueba can be disabled per tenant | verified working | [test_features](../tests/test_features.py) | 1 |
| ueba multi host fanout | verified working | [test_features](../tests/test_features.py) | 1 |
| ueba new source ip | verified working | [test_features](../tests/test_features.py) | 1 |
| ueba off hours and dormant | verified working | [test_features](../tests/test_features.py) | 1 |
| ueba rare process and event spike | verified working | [test_features](../tests/test_features.py) | 1 |
| advice mask and policy | verified working | [test_fusion](../tests/test_fusion.py) | 1 |
| archive policy | verified working | [test_fusion](../tests/test_fusion.py) | 1 |
| formats | verified working | [test_fusion](../tests/test_fusion.py) | 1 |
| log hints | verified working | [test_fusion](../tests/test_fusion.py) | 10 |
| team metrics and intel | verified working | [test_fusion](../tests/test_fusion.py) | 1 |
| all report formats and downloads | verified working | [test_master](../tests/test_master.py) | 1 |
| export structure | verified working | [test_master](../tests/test_master.py) | 1 |
| report file boundary | verified working | [test_master](../tests/test_master.py) | 1 |
| drop scope and links | verified working | [test_master](../tests/test_master.py) | 1 |
| encoded guard and expired exposure | verified working | [test_master](../tests/test_master.py) | 1 |
| every behavior label reaches matcher | verified working | [test_master](../tests/test_master.py) | 1 |
| hunt range pivots | verified working | [test_master](../tests/test_master.py) | 1 |
| indicator type and expiry | verified working | [test_master](../tests/test_master.py) | 1 |
| known ip beyond first hundred | verified working | [test_master](../tests/test_master.py) | 1 |
| shift and specialized exports | verified working | [test_master](../tests/test_master.py) | 1 |
| unrelated missing groups | verified working | [test_master](../tests/test_master.py) | 2 |
| utc and backfill | verified working | [test_master](../tests/test_master.py) | 1 |
| watch utf16 same metadata | verified working | [test_master](../tests/test_master.py) | 1 |
| MCP import budget and drop-folder visibility | verified working | [test_mcp](../tests/test_mcp.py) | 2 |
| MCP transport generation and credential audit rollback | verified working | [test_mcp](../tests/test_mcp.py) | 2 |
| mcp import auto detects | verified working | [test_mcp](../tests/test_mcp.py) | 1 |
| mcp initialize and tools list | verified working | [test_mcp](../tests/test_mcp.py) | 1 |
| mcp key cannot use ingest endpoint | verified working | [test_mcp](../tests/test_mcp.py) | 1 |
| mcp notification returns 202 | verified working | [test_mcp](../tests/test_mcp.py) | 1 |
| mcp read tools and audit | verified working | [test_mcp](../tests/test_mcp.py) | 1 |
| mcp requires scoped key | verified working | [test_mcp](../tests/test_mcp.py) | 1 |
| mcp scopes read and write | verified working | [test_mcp](../tests/test_mcp.py) | 1 |
| mcp token cli and backup cli | verified working | [test_mcp](../tests/test_mcp.py) | 1 |
| mcp token routes and rbac | verified working | [test_mcp](../tests/test_mcp.py) | 1 |
| deployment excludes simulation | verified working | [test_monitoring](../tests/test_monitoring.py) | 5 |
| fixture feeds | verified working | [test_monitoring](../tests/test_monitoring.py) | 3 |
| host watch and heartbeat | verified working | [test_monitoring](../tests/test_monitoring.py) | 1 |
| model tiers | verified working | [test_monitoring](../tests/test_monitoring.py) | 3 |
| source policy and combined filters | verified working | [test_monitoring](../tests/test_monitoring.py) | 1 |
| capacity | verified working | [test_nyxara](../tests/test_nyxara.py) | 1 |
| default mfa blocks password only sessions | verified working | [test_nyxara](../tests/test_nyxara.py) | 1 |
| password change cancels pending enrollment | verified working | [test_nyxara](../tests/test_nyxara.py) | 1 |
| triage preview | verified working | [test_nyxara](../tests/test_nyxara.py) | 7 |
| agent enrollment and ingest with agent token | verified working | [test_platform](../tests/test_platform.py) | 1 |
| asset criticality raises risk | verified working | [test_platform](../tests/test_platform.py) | 1 |
| Legacy mode restrictions | verified working | [test_platform](../tests/test_platform.py) | 1 |
| bootstrap creates admin and content | verified working | [test_platform](../tests/test_platform.py) | 1 |
| dlp scan classifies sensitive text | verified working | [test_platform](../tests/test_platform.py) | 1 |
| guardrail injection secret and mcp policy | verified working | [test_platform](../tests/test_platform.py) | 1 |
| hunt query syntax | verified working | [test_platform](../tests/test_platform.py) | 1 |
| ingest requires key and creates alert | verified working | [test_platform](../tests/test_platform.py) | 1 |
| login forces password change and policy | verified working | [test_platform](../tests/test_platform.py) | 1 |
| mfa enrol verify and recovery | verified working | [test_platform](../tests/test_platform.py) | 1 |
| password change blocks other endpoints until done | verified working | [test_platform](../tests/test_platform.py) | 1 |
| playbook import rejects unknown action | verified working | [test_platform](../tests/test_platform.py) | 1 |
| rbac blocks analyst from admin actions | verified working | [test_platform](../tests/test_platform.py) | 1 |
| reports and audit chain tamper detection | verified working | [test_platform](../tests/test_platform.py) | 1 |
| responder cannot manage users but can run playbook | verified working | [test_platform](../tests/test_platform.py) | 1 |
| rule lifecycle requires tests | verified working | [test_platform](../tests/test_platform.py) | 1 |
| sequence rule detects failure then success | verified working | [test_platform](../tests/test_platform.py) | 1 |
| setup complete and onboarding | verified working | [test_platform](../tests/test_platform.py) | 1 |
| soar blast radius warns on protected asset | verified working | [test_platform](../tests/test_platform.py) | 1 |
| soar dry run does not mutate and high impact needs second approver | verified working | [test_platform](../tests/test_platform.py) | 1 |
| tenant isolation | verified working | [test_platform](../tests/test_platform.py) | 1 |
| threshold dedup and suppression | verified working | [test_platform](../tests/test_platform.py) | 1 |
| ai panel | verified working | [test_polish](../tests/test_polish.py) | 1 |
| behavior queue | verified working | [test_polish](../tests/test_polish.py) | 1 |
| case atomic and review only | verified working | [test_polish](../tests/test_polish.py) | 1 |
| console osint routes | verified working | [test_polish](../tests/test_polish.py) | 1 |
| grouped evidence | verified working | [test_polish](../tests/test_polish.py) | 1 |
| inert evaluation | verified working | [test_polish](../tests/test_polish.py) | 1 |
| installer output and agent digest | verified working | [test_polish](../tests/test_polish.py) | 1 |
| private checkout install permissions | verified working | [test_polish](../tests/test_polish.py) | 1 |
| provider scope | verified working | [test_polish](../tests/test_polish.py) | 1 |
| artifact boundary | verified working | [test_quality](../tests/test_quality.py) | 1 |
| display | verified working | [test_quality](../tests/test_quality.py) | 1 |
| feature block | verified working | [test_quality](../tests/test_quality.py) | 1 |
| matcher boundaries | verified working | [test_quality](../tests/test_quality.py) | 1 |
| profiles | verified working | [test_quality](../tests/test_quality.py) | 1 |
| custom authoring, isolation, country grouping and approval | verified working | [test_authoring](../tests/test_authoring.py) | 8 |
| passive enrichment, cohorts, DNS, inventories, privacy and drift | verified working | [signal tests](../tests/test_signals.py) | 10 |
| provenance and independent review | verified working | [provenance tests](../tests/test_provenance.py) | 8 |
| flagged automation stays advisory | verified working | [automation tests](../tests/test_ai_automation.py) | 1 |
| library ingest and negative controls | verified working | [test_quality](../tests/test_quality.py) | 1 |
| library playbooks | verified working | [test_quality](../tests/test_quality.py) | 1 |
| replay every rule | verified working | [test_quality](../tests/test_quality.py) | 1 |
| translate | verified working | [test_quality](../tests/test_quality.py) | 1 |
| visibility | verified working | [test_quality](../tests/test_quality.py) | 1 |
| backup manifest and failure cleanup | verified working | [test_release_safety](../tests/test_release_safety.py) | 1 |
| cli updates runtime address | verified working | [test_release_safety](../tests/test_release_safety.py) | 1 |
| install preflight | verified working | [test_release_safety](../tests/test_release_safety.py) | 6 |
| network config isolated and fail closed | verified working | [test_release_safety](../tests/test_release_safety.py) | 1 |
| offline preflight validates manifest | verified working | [test_release_safety](../tests/test_release_safety.py) | 1 |
| setup preserves active session and revokes others | verified working | [test_release_safety](../tests/test_release_safety.py) | 1 |
| setup rejects incomplete password and rolls back | verified working | [test_release_safety](../tests/test_release_safety.py) | 1 |
| site metadata and content match distribution | verified working | [test_release_safety](../tests/test_release_safety.py) | 1 |
| telemetry counts all retained archives | verified working | [test_release_safety](../tests/test_release_safety.py) | 1 |
| tenant admin cannot manage shared server | verified working | [test_release_safety](../tests/test_release_safety.py) | 1 |
| update archive and plan | verified working | [test_release_safety](../tests/test_release_safety.py) | 1 |
| update manifest required | verified working | [test_release_safety](../tests/test_release_safety.py) | 1 |
| updater cli has no runtime dependencies | verified working | [test_release_safety](../tests/test_release_safety.py) | 1 |
| agent reenroll keeps one asset | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| agent uses configured state directory | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| ai assets mcp red and intel odd types | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| ai call with bad types is accepted | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| ai call with odd mcp server is accepted | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| analyst can disable own mfa | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| approved run passes created case id to next steps | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| artifact tool aliases and size limit | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| backup and report files are private | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| bad inputs return 4xx not 500 | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| boolean flags are strict | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| case and agent fields with odd types do not cause 500 | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| chunked oversized body is rejected | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| concurrent first events create one asset one identity one alert | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| create rule with publish needs tests | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| csv export and report escape formula cells | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| deception tokens list and remove | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| event ids are not reused by siblings | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| evidence requires a case in same tenant | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| heartbeat reports isolation state | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| hunt rejects sql injection and bad numbers | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| indicator and suppression validate expiry | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| indicator csv extra columns are ignored | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| indicator import validates expiry | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| ingest signature verification | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| invalid regex and attack type rejected | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| malformed ingest events do not crash | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| malformed parser records do not crash | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| malformed rule selection is rejected | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| mcp token and rule publish are strict booleans | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| mfa challenge survives a wrong code | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| must change password blocks stream and artifact import | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| playbook change blocks stale approval | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| playbook params survive approval | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| playbook step id must be text and params must be mapping | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| recovery code can be used once | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| rule condition quantifiers and shape validation | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| rule confidence must be numeric | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| same email in two tenants logs into the right account | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| security admin cannot escalate or touch super admin | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| setup state does not leak data path | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| soar report kind cannot escape reports dir | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| super admin cannot change own role | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| suppression match must be object | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| system and capacity counts are tenant scoped | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| update rule rejects non object tests | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| update user role odd type returns 422 | verified working | [test_security_audit](../tests/test_security_audit.py) | 1 |
| 3164 | verified working | [test_syslog](../tests/test_syslog.py) | 1 |
| 5424 | verified working | [test_syslog](../tests/test_syslog.py) | 1 |
| bad mapping fails closed | verified working | [test_syslog](../tests/test_syslog.py) | 4 |
| failure does not stop consumer | verified working | [test_syslog](../tests/test_syslog.py) | 1 |
| invalid numeric setting never uses default | verified working | [test_syslog](../tests/test_syslog.py) | 2 |
| malformed | verified working | [test_syslog](../tests/test_syslog.py) | 8 |
| shutdown with partial tcp frame | verified working | [test_syslog](../tests/test_syslog.py) | 1 |
| udp tcp ingestion and audit | verified working | [test_syslog](../tests/test_syslog.py) | 1 |
| unknown oversize and queue overflow | verified working | [test_syslog](../tests/test_syslog.py) | 1 |
| anyrun and cuckoo | verified working | [test_tool_parsers](../tests/test_tool_parsers.py) | 1 |
| auto detect formats | verified working | [test_tool_parsers](../tests/test_tool_parsers.py) | 1 |
| auto detect list and ndjson shapes | verified working | [test_tool_parsers](../tests/test_tool_parsers.py) | 1 |
| Artifact quota, active tenant selection, archive safety, retry and concurrent maintenance | verified working | [test_tool_parsers](../tests/test_tool_parsers.py) | 5 |
| cli import artifact auto | verified working | [test_tool_parsers](../tests/test_tool_parsers.py) | 1 |
| drop folder auto import | verified working | [test_tool_parsers](../tests/test_tool_parsers.py) | 1 |
| elk nested ecs document | verified working | [test_tool_parsers](../tests/test_tool_parsers.py) | 1 |
| import endpoint auto detects | verified working | [test_tool_parsers](../tests/test_tool_parsers.py) | 1 |
| misp indicators match ingested events | verified working | [test_tool_parsers](../tests/test_tool_parsers.py) | 1 |
| misp parse and indicator import | verified working | [test_tool_parsers](../tests/test_tool_parsers.py) | 1 |
| new artifact rules fire | verified working | [test_tool_parsers](../tests/test_tool_parsers.py) | 1 |
| openvas xml and csv | verified working | [test_tool_parsers](../tests/test_tool_parsers.py) | 1 |
| ossec text and json | verified working | [test_tool_parsers](../tests/test_tool_parsers.py) | 1 |
| security onion csv | verified working | [test_tool_parsers](../tests/test_tool_parsers.py) | 1 |
| snort fast and json | verified working | [test_tool_parsers](../tests/test_tool_parsers.py) | 1 |
| search export JSON and CSV | verified working | [test_tool_parsers](../tests/test_tool_parsers.py) | 1 |
| tool registry covers requested tools | verified working | [test_tool_parsers](../tests/test_tool_parsers.py) | 1 |
| velociraptor and autopsy | verified working | [test_tool_parsers](../tests/test_tool_parsers.py) | 1 |
| wireshark text and csv | verified working | [test_tool_parsers](../tests/test_tool_parsers.py) | 1 |
| yara and clamav | verified working | [test_tool_parsers](../tests/test_tool_parsers.py) | 1 |
| agent keeps damaged record | verified working | [test_transport](../tests/test_transport.py) | 1 |
| agent retains unacknowledged events | verified working | [test_transport](../tests/test_transport.py) | 6 |
| credential transport | verified working | [test_transport](../tests/test_transport.py) | 3 |
| mcp never disables verification | verified working | [test_transport](../tests/test_transport.py) | 1 |
| xml restrictions | verified working | [test_transport](../tests/test_transport.py) | 1 |
| ai hunt and playbook generation | verified working | [test_v1_features](../tests/test_v1_features.py) | 1 |
| ai report summary uses context | verified working | [test_v1_features](../tests/test_v1_features.py) | 1 |
| dlp enabled requires real bool | verified working | [test_v1_features](../tests/test_v1_features.py) | 1 |
| dlp host policies | verified working | [test_v1_features](../tests/test_v1_features.py) | 1 |
| honeypot post form and rate limit | verified working | [test_v1_features](../tests/test_v1_features.py) | 1 |
| honeypot public route and simulation | verified working | [test_v1_features](../tests/test_v1_features.py) | 1 |
| install bundle and single use enrollment | verified working | [test_v1_features](../tests/test_v1_features.py) | 1 |
| installer rejects bad platform without creating token | verified working | [test_v1_features](../tests/test_v1_features.py) | 1 |
| network flow analysis | verified working | [test_v1_features](../tests/test_v1_features.py) | 1 |
| network flow malformed numbers do not 500 | verified working | [test_v1_features](../tests/test_v1_features.py) | 1 |
| network settings and allowlist | verified working | [test_v1_features](../tests/test_v1_features.py) | 1 |
| new roles and reports | verified working | [test_v1_features](../tests/test_v1_features.py) | 1 |
| public network info | verified working | [test_v1_features](../tests/test_v1_features.py) | 1 |
| report table sanitizes cells | verified working | [test_v1_features](../tests/test_v1_features.py) | 1 |
| static token rejects host change | verified working | [test_v1_features](../tests/test_v1_features.py) | 1 |
| take action on alert | verified working | [test_v1_features](../tests/test_v1_features.py) | 1 |
| tenant settings strict validation | verified working | [test_v1_features](../tests/test_v1_features.py) | 1 |
| tenant update and telemetry | verified working | [test_v1_features](../tests/test_v1_features.py) | 1 |
| threat intel airgap defaults | verified working | [test_v1_features](../tests/test_v1_features.py) | 1 |
| threat intel ssrf guards and api key header | verified working | [test_v1_features](../tests/test_v1_features.py) | 1 |
| windows installer and public script | verified working | [test_v1_features](../tests/test_v1_features.py) | 1 |
| Scanner metadata extraction, malformed input and size limits | verified working | [test_expansion](../tests/test_expansion.py) | 10 |
| Drop folder, channel scope, source corroboration, automation oversight, air-gap policy and batch limits | verified working | [test_expansion](../tests/test_expansion.py) | 6 |
| Response safeguards, drills, closure, handover, directory, relay and model pins | verified working | [test_maturity](../tests/test_maturity.py) | 10 |
| Recovery, sharing, workload, release and object alert to review playbook | verified working | [test_quality](../tests/test_quality.py) | 1 |
| Numeric evidence, parser limits, source replay and scanner fallback | verified working | [test_service_evidence](../tests/test_service_evidence.py) | 5 |
