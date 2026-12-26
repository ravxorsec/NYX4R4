# Service coverage and vulnerability assessment

## Inventory on main

20 new detection definitions and eight new review playbooks bring the library to **265 rule files grouped into 263 reviewed detection families** and **113 playbook files grouped into 44 workflow families**. Each family represents a behavior or workflow pattern. File counts include variations. See the [tested examples and response links](MASSIVE_EXPANSION_REPORT.md#scenario-index) and [assessment findings](VAPT_FINDINGS.md). The security scope was vulnerability assessment only.

All 265 rules have distinct firing positions on the shared replay streams. Two pairs still express the same practical behavior. Anonymous cluster secret listing uses 1068 and 1193. Private package resolution uses 1197 and 1243. Keep both layouts for compatibility but count each pair once. A proposed Telnet variant overlapped 1121 and was replaced before publication. Workflow grouping ignores order, names and wording while retaining typed actions, repetitions, kind, type and approval flags. Other semantic overlaps may remain.

The labeled per-rule corpus produced 265 true positives, 1,821 true negatives, no false positives and no false negatives. Precision and recall were both 100% on these fixtures only. Neither metric estimates field performance. The full pipeline tests separately check that positive examples reach the expected rule and new procedures preview the relevant alert. The typed execution harness checks every playbook, including preview effects and second approval where required.

## Source review

Numbers refer to nyx- rule identifiers. Enriched contracts require the sender to provide the named policy, identity or time-window facts. A rule file does not install a vendor connector. The [replay records](../detections/replay.json) show exact input keys and misses. All new rules carry test quality, severity and ATT&CK context. A mapped exposure identifies a possible risk and does not establish that a technique occurred.

| Input | Gap or existing evidence | Response and boundary |
|---|---|---|
| AWS audit | 1249 catches a successful loss of management-event scope despite continued logging | Compare the previous and current selector policy with the approved change. |
| Azure activity | 1250 checks a production security-tier downgrade | Verify subscription and recover the previous protection level. |
| Entra | 1251 combines tenant consent, mail access and offline privileges without approval | Review the delegated scope and subsequent use. |
| Okta | 1252 requires a successful signing-key change outside authorized change control | Verify key history with the federation owner. |
| GCP | 1253 covers successful nonowner destruction of a production secret version | Verify the change record and restore options. |
| Microsoft 365 and Exchange | Existing forwarding, mailbox delegation and deletion evidence in 1135–1138 and 1190 | Preserve affected rule IDs and recipient details. Review SendAs delegation. |
| Workspace | 1191 checks a restricted folder ownership transfer | Confirm the receiving domain and scope. |
| Kubernetes | 1254 distinguishes successful anonymous service-account token issuance from list or exec events | Preserve request ID and review RBAC. Never retain token contents. |
| Docker and container runtime | 1194–1195 cover host writes and admission exceptions | Check volume ownership and exception expiry. |
| Repository and build | 1196–1200 and 1242–1243 cover signing, registry and release integrity | Verify the source digest independently. |
| Endpoint agent and EDR | 1255 distinguishes an online host losing telemetry after protection removal from routine maintenance | Compare heartbeat and tamper events. Requires upstream window correlation. |
| Windows, Linux and macOS | Existing service, scheduled job, startup and process evidence, including 1216–1219 | Preserve file and process lineage. Inventory alone cannot supply an execution timeline. |
| Fortinet VPN | 1257 detects a protected route excluded from a required full tunnel | Compare effective and approved routes. |
| Palo Alto gateway | 1258 checks a post-revocation flow after the grace interval | Verify session termination and flow timing. |
| Cisco remote management | 1119 and 1203 cover outside access and VLAN policy | Review AAA and device change evidence. |
| MikroTik | 1259 checks active DNS redirection to an unapproved resolver | Confirm the destination and prior routing policy. |
| pfSense | 1121 and 1205 cover WAN management and remote desktop forwarding | Review policy and NAT evidence. A second Telnet rule was rejected. |
| Firewall flow | 1260 requires an allowed, established bulk SMB transfer out of a backup segment | Corroborate destination ownership and byte direction. |
| Switch and wireless | 1206–1207 cover DHCP and SSID anomalies | Verify switch port and approved access point inventory. |
| OT, radio and communications | 1261 covers a recorded controller erase outside maintenance. Existing 1131–1134 cover modem, PBX and OT observations | Passive records only. No industrial device control. |
| Network and flow | 1256 adds a completed large SMTP transfer with small return flow | Check relay roles and authorized mail batches. Flow data cannot establish encrypted content. |
| JA3 and JA4 | 1212–1213 cover reuse and unexpected service posture | Compare associated hosts. Fingerprints do not identify an individual. |
| Ensemble and identity baselines | 1224–1225 require contextual corroboration | Compare peers and historical access. Novelty alone is insufficient. |
| DLP and browser | 1262 requires completed extension transfer of restricted content to a public model | Confirm classification and destination without copying prompts. |
| AI and MCP | 1263 checks a protected cross-organization read without delegation | Trace authorization and evidence IDs. |
| Honeypot and canaries | 1264 requires verified use of a signing decoy outside an exercise | Verify placement and preserve the observed reference. |
| Compliance and recovery | 1265 detects expired protected versions under an unapproved policy | Review the recovery point and rehearse restoration. |
| Payment, ERP and commerce | Existing 1157–1159 and 1231 cover approval and beneficiary changes | Reconcile settlement and authorization records. |
| Database, web and mail | Existing service and application rules depend on audit, process and message evidence | Check original records before attribution. Generic syslog alone cannot supply missing fields. |

## Saved artifact review

The [31 parser contracts](tool-integrations.md) map imports to normalized events. All readers have invalid-input and size checks. Supported fixtures do not imply complete coverage of every export version.

| Reader | Decision |
|---|---|
| sarif | Retain pending and rejected suppressions. Review elevated findings. |
| bandit | 1248 flags B501 certificate verification findings at medium or high. |
| semgrep | Only explicit boolean true marks an ignored result. |
| trivy | 1247 uses critical package findings. Preserve source identifier. |
| grype | Apply 1247 to critical vulnerability matches. |
| checkov | Review elevated policy failures. A check ID alone does not establish resource exposure. |
| pip_audit | Retain vulnerability IDs. Missing severity stays unrated. |
| gitleaks | 1246 routes credential leads to owner review without copying the secret into the event. |
| npm_audit | Apply 1247 to critical package entries. |
| dependency_check | Apply 1247 to critical dependency findings. |
| nmap_xml | Use 1019 for relevant exposed services. |
| nmap_text | Share 1019 with XML rather than duplicate the condition. |
| tcpdump | Limited connection evidence. Do not infer session totals from a packet. |
| wireshark | Retain connection context for hunt and enrichment. |
| zeek_conn | 1256 uses service, port, connection state and directional byte counts. |
| suricata_eve | Use 1020 for severe alerts. Keep OT flow observations passive. |
| snort | Share 1020 for normalized high-priority IDS records. |
| ossec | Retain 1026 for elevated host alerts. |
| security_onion | Use 1020 where the exported record supplies IDS evidence. |
| splunk | Route saved IDS and flow evidence by event shape. |
| elk | Preserve nested event context and apply shared IDS checks. |
| openvas | Prioritize critical findings via 1025. |
| yara | Use 1024 for observed match results. |
| clamav | Share 1024 for scanner detections. |
| misp | Import indicators for matching. An indicator is not a sighting. |
| anyrun | Existing 1023 uses reported sandbox verdicts. |
| cuckoo | Share the sandbox rule with normalized verdicts. |
| velociraptor | Retain endpoint artifacts for contextual investigation. |
| autopsy | Timeline evidence remains searchable without automatic malicious classification. |
| ghidra | 1021 reviews suspicious import combinations, without assuming execution. |
| msf_log | 1022 reviews saved evidence only. |

## Verification and limits

Run python tools/quality_inventory.py, python tools/validate_content.py and python -m pytest tests -q. The [service tests](../tests/test_service_evidence.py) trace scanner and flow inputs through real parsers and tenant ingestion. New review procedures use case tasks, report generation, in-app notification requests and optional second review. No new executor was introduced. The synthetic browser run imported a secret finding, opened its alert and verified a single linked playbook. Live vendor appliances, upstream classifications and production incident outcomes were not verified.

The [PR checks](https://github.com/ravxorsec/NYX4R4/actions/workflows/ci.yml) are the commit-specific publication record. Use the [site](https://ravxorsec.github.io/NYX4R4/) for the current presentation and the [source tree](https://github.com/ravxorsec/NYX4R4) for the exact library.
