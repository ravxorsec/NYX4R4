# 1.3 feature checks

Scope is a single-node evaluation. The console smoke check opened 29 views. The evidence below identifies automated checks in [tests](../tests), with synthetic data. “Works” applies only to the stated check. External device and provider interoperability needs a separate acceptance run.

| Area | Result | Evidence and boundary |
|---|---|---|
| Ingest | Works | test_syslog.py · mapped sources, framing and drop counters |
| Normalization | Partially works | test_quality.py · selected formats only |
| Detection | Works | test_quality.py · bundled replay |
| Risk | Fixed | test_polish.py · preserve highest grouped risk explanation |
| Alerts | Works | test_polish.py · review queue |
| Hunting | Partially works | test_nyxara.py · local queries, no distributed benchmark |
| Cases | Fixed | test_ai_automation.py and test_polish.py · listing, atomic creation and rollback |
| SOAR | Works | test_ai_automation.py · approval required |
| AI and MCP | Partially works | test_mcp.py and test_polish.py · local controls, no connected model benchmark |
| Network monitor | Partially works | test_defense_features.py · policy tests only |
| Honeypot | Works | test_defense_features.py · synthetic interactions |
| Agent | Partially works | test_polish.py · installer digest contract, no native Windows run |
| UEBA | Works | test_features.py · rare process, fanout and time windows |
| Artifact import | Partially works | test_tool_parsers.py · fixtures for parser profiles, vendor versions unverified |
| Local AI | Partially works | test_features.py · deterministic fallback, model unavailable in lab |
| Zero trust | Works | test_defense_features.py · local policy |
| Assets | Works | test_defense_features.py · local inventory |
| Payments and ERP | Partially works | test_defense_features.py · webhook, no bank connection |
| Employee exposure and social | Fixed | test_polish.py · console routes and provider scope |
| Dark web | Partially works | test_defense_features.py · imported intelligence only |
| Browser trust | Partially works | test_defense_features.py · policy surface only, device assurance unverified |
| Compliance | Partially works | VERIFICATION.md · mappings only |
| Live updates | Partially works | test_features.py · stream access control, reconnect load unverified |
| Backup | Works | test_features.py · creation, download and permissions |
| DLP | Partially works | test_platform.py · synthetic scope, coverage unmeasured |
| Threat intelligence | Works | test_features.py · JSON and CSV indicator import |
| Purple | Partially works | local simulations only, see VERIFICATION.md |
| Red execution | Not built | test_features.py · authorization revocation, no offensive runtime |
| Deception | Works | test_enterprise.py · local canary path |
| RBAC | Works | test_nyxara.py · role restrictions |
| Audit | Works | test_defense_features.py · chain checks, no external anchor guarantee |

## AI Threat Intelligence

See [event fields and inert fixtures](../backend/nyx4r4/behavior.py). Submit sensor observations through the normal tenant ingestion route. Review AI & MCP for synthetic scores and case details for recent linked event references. Nine matching and nine benign examples yield nine true positives and nine true negatives, with no errors in that small set. Precision and recall both equal 1 on these hand-selected inputs. They are regression checks, with no independent validation on malicious files or generated campaigns.

The engine uses supplied process, API sequence, byte histogram, sandbox verdict, mail and session observations. Check sender ownership, process lineage and account history before containment. A sensor may omit a field or be wrong. No live sandbox, memory scanner, AI attribution, deepfake classification, independent novel-pattern discovery or automatic remote quarantine is provided. Unobserved behavior can be missed. Case references cover up to 50 recent linked events. Use the original records for payload review.
