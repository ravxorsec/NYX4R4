# Source and license register

GitHub repository metadata and revision survey, 20 December 2026. These are references. No code, rules, dashboards, licensed datasets or attack procedures from these projects were copied. Where repository metadata did not identify one license, no reuse rights are assumed. Recheck individual file terms before any import or redistribution.

| Reference at surveyed revision | License metadata or restriction | Design observation |
|---|---|---|
| [SigmaHQ/sigma · 5ba74f214919](https://github.com/SigmaHQ/sigma/tree/5ba74f214919) | Detection Rule License, check per file | Log source and selection separation |
| [Yara-Rules/rules · 0f93570194a8](https://github.com/Yara-Rules/rules/tree/0f93570194a8) | GPL-2.0 | Metadata and match tags |
| [mitre-attack/attack-stix-data · a8db2f52eb93](https://github.com/mitre-attack/attack-stix-data/tree/a8db2f52eb93) | MITRE terms | Stable technique references |
| [mitre-attack/car · 1b922fe1527d](https://github.com/mitre-attack/car/tree/1b922fe1527d) | Apache-2.0 | Separate analytic hypotheses and evidence |
| [Atomic test scenarios · a0e3f9bc69fe](https://github.com/redcanaryco/atomic-red-team/tree/a0e3f9bc69fe) | MIT | Repeatable fixture scenarios only |
| [wazuh/wazuh · ce5e4b54d993](https://github.com/wazuh/wazuh/tree/ce5e4b54d993) | Mixed, inspect file | Decoder and rule testing |
| [Velocidex/velociraptor · f49eb271a4c4](https://github.com/Velocidex/velociraptor/tree/f49eb271a4c4) | Mixed, inspect file | Explicit collection artifacts |
| [OpenCTI-Platform/opencti · 1324bc54a35b](https://github.com/OpenCTI-Platform/opencti/tree/1324bc54a35b) | Mixed, inspect file | Source provenance |
| [MISP/MISP · b7c9f7cbfc44](https://github.com/MISP/MISP/tree/b7c9f7cbfc44) | AGPL-3.0 | Indicator types and lifecycle |
| [TheHive-Project/TheHive · d390a0316ccd](https://github.com/TheHive-Project/TheHive/tree/d390a0316ccd) | AGPL-3.0, archived | Case tasks and assignment |
| [TheHive-Project/Cortex · c467eb8f191c](https://github.com/TheHive-Project/Cortex/tree/c467eb8f191c) | AGPL-3.0 | Separate analysis and response |
| [Shuffle/Shuffle · 9d11d6940e25](https://github.com/Shuffle/Shuffle/tree/9d11d6940e25) | AGPL-3.0 | Workflow approvals |
| [StackStorm/st2 · d7293fed0f21](https://github.com/StackStorm/st2/tree/d7293fed0f21) | Apache-2.0 | Typed action boundaries |
| [zeek/zeek · 13366d62d5ef](https://github.com/zeek/zeek/tree/13366d62d5ef) | Inspect file | Connection records and field headers |
| [osquery/osquery · 3317ed8565c6](https://github.com/osquery/osquery/tree/3317ed8565c6) | Multiple terms | Inventory snapshots |
| [falcosecurity/falco · 7b0da58d853c](https://github.com/falcosecurity/falco/tree/7b0da58d853c) | Apache-2.0 | Runtime event context |
| [elastic/detection-rules · b7ce16ae6827](https://github.com/elastic/detection-rules/tree/b7ce16ae6827) | Elastic terms | Regression fixtures |
| [opensearch-project/security-analytics · cb18110f26ce](https://github.com/opensearch-project/security-analytics/tree/cb18110f26ce) | Apache-2.0 | Mapping before detection |
| [grafana/grafana · ab3d9b945a33](https://github.com/grafana/grafana/tree/ab3d9b945a33) | AGPL-3.0 | Distinguish missing measurements from zero |
| [OISF/suricata · 1699232e2e75](https://github.com/OISF/suricata/tree/1699232e2e75) | GPL-2.0 | EVE records |
| [snort3/snort3 · 8c5d93cfcd3a](https://github.com/snort3/snort3/tree/8c5d93cfcd3a) | Inspect file | Signature identity versus event identity |

[ET Open](https://rules.emergingthreats.net/), [D3FEND](https://d3fend.mitre.org/), [CAR](https://car.mitre.org/), [ATT&CK](https://attack.mitre.org/), [Sigma specification](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html), [ECS](https://www.elastic.co/guide/en/ecs/current/ecs-field-reference.html) and [OCSF](https://schema.ocsf.io/) are reference publications as consulted on the survey date. No version of those feeds is shipped. Review the publisher's terms before loading content. See [distributed components](../THIRD_PARTY_NOTICES.md), [design references](adr/0004-defensive-controls.md) and release CycloneDX files for the runtime.

[defusedxml 0.7.1](https://pypi.org/project/defusedxml/0.7.1/) is a PSF-licensed runtime dependency installed from the hash-locked distribution. Its code was not copied into the project. The complete Python distribution versions and accepted hashes are in [requirements.txt](../requirements.txt).
NYXARA 1.3 behavior heuristics and synthetic observations are original project work. No external rule corpus or model weights are included in this change.

## Optional indicator sources in 1.5

[Feodo Tracker](https://feodotracker.abuse.ch/), [Emerging Threats](https://rules.emergingthreats.net/) and [OpenPhish](https://openphish.com/) supply text feeds on operator request. Check each provider's terms before retrieval or redistribution. No feed data or provider code is bundled.

## Detection expansion on main

- [Nebulock macOS CoreSigma](https://github.com/Nebulock-Inc/macos-coresigma/tree/0ac1f7f9803be734ad0e17150f786bd70e967ea5), MIT. Six converted selections with local scopes, quality tags and test events. Three add file or command constraints. Retain the [full notice](../NOTICE).
- [SigmaHQ](https://github.com/SigmaHQ/sigma/tree/5ba74f214919cf937f1f1c37ea0044940913eca0), DRL 1.1. Conversion audit only.
- [Agent Threat Rules](https://github.com/Agent-Threat-Rule/agent-threat-rules/tree/b460396fb5960618cf94ab22fba7ec389f86f5f2), MIT repository. No compatible drafts or imported rules.
- [Enterprise ATT&CK](https://github.com/mitre-attack/attack-stix-data), MITRE terms. Technique identifiers and tactic references only. No software or STIX corpus included.

## Passive defensive signals · December 2026

Original implementations based on public interface descriptions. No external library, model, rule pack, threat feed or implementation source was added. No third-party license grant is relied upon to copy implementation code. Existing runtime dependencies retain their recorded terms. Training screenshots are NYXARA console captures.

- [Salesforce JA3 description](https://engineering.salesforce.com/tls-fingerprinting-with-ja3-and-ja3s-247362855967/) and [FoxIO JA4 client specification](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md). Only passive client metadata is used. No JA4+ modules.
- [Pwned Passwords range protocol](https://haveibeenpwned.com/API/v3#SearchingPwnedPasswordsByRange). Local suffix matching only. No breach dataset included.
- [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html), [CycloneDX 1.5](https://cyclonedx.org/docs/1.5/json/) and [SPDX 2.3](https://spdx.github.io/spdx-spec/v2.3/). Output vocabulary only. No schemas incorporated.

## Evidence library

The Windows service and channel mappings are original converter logic. The pinned source revisions above were checked for compatibility only in this pass. No new external rule, playbook, parser implementation or runtime package was incorporated. Scanner names in the [format table](tool-integrations.md#saved-scanner-reports) identify data contracts. The JSON fixtures were authored locally.

The operational safeguards use the existing runtime dependencies in [the runtime SBOM](runtime.cdx.json). The staging utility invokes an independently installed PostgreSQL client. No database binaries or external detection content ship in this change. See [decision 0012](adr/0012-operational-safeguards.md).

[Service evidence expansion](adr/0013-service-evidence.md) uses original selectors and synthetic records, the existing ATT&CK identifier mapping and the current dependencies. No vendor implementation, rule text or new third-party runtime code was imported.
