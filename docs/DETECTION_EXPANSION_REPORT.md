# Historical detection expansion · before the evidence library

For 265 bundled rules and 113 playbooks (44 workflow families) on main see the [latest validated library](MASSIVE_EXPANSION_REPORT.md). All figures and instructions below describe the earlier snapshot.

That snapshot contained **183 bundled rules** and **48 playbooks**. The earlier 1.5.2 artifacts retain their original library. Existing tenants keep edited definitions. No production accuracy or competitive ranking follows from this inventory.

## What passed

| Synthetic rule replay | TP | FP | TN | FN | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|
| All rules | 183 | 0 | 1185 | 0 | 100% | 100% |

One expected terminal match per rule. The 1368 decisions include earlier events in positive streams, negative controls and a benign login per rule. Percentages are micro-averages. The fixtures were authored alongside the rules and are too small to estimate field error rates. All rules carry test quality, severity and an ATT&CK reference. Published is a lifecycle state. No rule is labeled field-stable.

The 145 additions comprise 139 original rules and six MIT adaptations. The tests send every new positive through tenant ingestion, check the resulting alert key, and run the new negatives against the expanded matcher set. Repeated selections with identical correlation settings fail validation. Web, database and WMI parent rules defer to an actual shell download or encoded PowerShell match on the same event. Disabling a specific rule leaves its parent fallback active. Source-wide failures and per-account failures remain separate because they aggregate different entities. The cloud ACL rule now requires affirmative public access evidence. The file rule covers cron and boot directory children.

All 48 playbooks ran in preview and execution mode on disposable local records. Tests compare rendered parameters, check case links and generated files, reject self-approval and resume through 29 independent approval gates. Record-only actions remain requests. The test fixture provides host, user, source IP, file, sender domain and host parameter. Verify real alert fields before use. See [action sequences and inputs](soar-guide.md).

## Coverage

There are 131 distinct mapped enterprise technique and sub-technique IDs. A rule counts once within each associated tactic and can contribute to several tactics. The console also retains historical planning entries. A technique is covered only when at least one published mapping has matching replay evidence. The validation catalog is a subset of ATT&CK. OT examples use enterprise impact analogues.

| Tactic | Rules |
|---|---:|
| collection | 10 |
| command-and-control | 11 |
| credential-access | 26 |
| defense-impairment | 27 |
| discovery | 4 |
| execution | 19 |
| exfiltration | 16 |
| impact | 23 |
| initial-access | 28 |
| lateral-movement | 6 |
| persistence | 55 |
| privilege-escalation | 48 |
| reconnaissance | 2 |
| resource-development | 1 |
| stealth | 26 |

| Log source category | Rules |
|---|---:|
| access | 3 |
| ai | 6 |
| ai_security | 2 |
| analytics | 4 |
| application | 6 |
| authentication | 3 |
| behavior | 3 |
| business | 4 |
| cloud | 29 |
| data | 7 |
| deception | 2 |
| device | 1 |
| email | 1 |
| endpoint | 12 |
| file | 10 |
| file_event | 2 |
| hids | 1 |
| identity | 23 |
| industrial | 1 |
| lab | 1 |
| mail | 7 |
| malware | 1 |
| network | 21 |
| process | 21 |
| process_creation | 4 |
| sandbox | 1 |
| static-analysis | 1 |
| syslog | 5 |
| vulnerability | 1 |

[Rule definitions](../detections) and [example payloads](../detections/replay.json) describe the input contract. Use each event_type and its data object together. Cloud, identity, VPN, EDR and firewall applications generally require a forwarder. Several rules require upstream enrichment such as a compliance flag, risk observation or one-minute flow aggregate. NYXARA does not infer those fields merely from a vendor name. Process path matching on macOS requires full paths and host.os. The behavior examples do not attribute authorship to an AI model.

## External conversion audit

[Source revisions and licenses](third-party.md). Counts cover all YAML files at each checkout root, including configuration, proposals and unsupported directories. Files are counted once. A syntax pass is only a draft.

| Repository | YAML files | Syntax passes | Rejected | Shipped |
|---|---:|---:|---:|---:|
| sigma | 4,561 | 437 | 4,124 | 0 |
| macos-coresigma | 125 | 14 | 111 | 6 |
| agent-threat-rules | 20,969 | 0 | 20,969 | 0 |

SigmaHQ uses DRL 1.1 outside the permitted license list. No SigmaHQ output was activated. Eight additional macOS drafts were held back because tool presence alone or ordinary administrative activity lacked sufficient context. Agent Threat Rules uses a different schema. No foreign rule text is included in rejection logs here. To produce a file-level JSONL log, run the converter on each pinned checkout as described below.

Enterprise reference SHA-256 `539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5`. Source mappings are in [the converter](../tools/sigma_convert.py). Source paths, hashes and original status are in the six adapted YAML files.

### sigma

| First rejection reason | Files |
|---|---:|
| ComposerError | 4 |
| condition expansion | 1303 |
| duplicate mapping | 1 |
| missing technique or unsupported status | 120 |
| missing title | 490 |
| non-mapping selection | 114 |
| size limit | 1 |
| unmapped field | 182 |
| unmapped log source | 846 |
| unsupported modifier or duplicate field | 145 |
| unsupported source keys | 892 |
| wildcard, placeholder or unsupported value | 26 |

### macos-coresigma

| First rejection reason | Files |
|---|---:|
| condition expansion | 10 |
| missing technique or unsupported status | 1 |
| missing title | 37 |
| non-mapping selection | 2 |
| special rule type | 7 |
| unmapped field | 3 |
| unmapped log source | 21 |
| unsupported condition | 6 |
| unsupported modifier or duplicate field | 2 |
| unsupported source keys | 20 |
| wildcard, placeholder or unsupported value | 2 |

### agent-threat-rules

| First rejection reason | Files |
|---|---:|
| ParserError | 8 |
| ScannerError | 9 |
| missing title | 546 |
| size limit | 4 |
| unmapped log source | 5 |
| unsupported source keys | 20397 |

## Reproduce

```bash
python -m pytest -q tests/test_quality.py
python tools/validate_content.py
PYTHONPATH=backend python -c 'from nyx4r4.replay import bundled; print({k:sum(v[k] for v in bundled().values()) for k in ("tp","fp","tn","fn")})'
python tools/sigma_convert.py /path/to/pinned/checkout > compatibility.jsonl
```

Use isolated test tenants. No public service credentials, external response effects or remote endpoint access are required.
