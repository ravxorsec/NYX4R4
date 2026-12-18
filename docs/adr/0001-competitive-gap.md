# ADR 0001 — Competitive gap analysis and differentiators

- **Status:** Accepted
- **Date:** 2026-12-15
- **Decision owner:** Ravxor product and engineering

## Context

NYX4R4 is positioned between agent-based open-source SIEM, commercial XDR, open-source SOAR, AI-security point tools, and standalone purple-team products. This ADR records what each alternative does well, where users struggle, and what NYX4R4 commits to. Each claim has a measurable success criterion and an honest tradeoff.

## Alternatives reviewed

### Wazuh (open-source SIEM/XDR)

Strengths: strong endpoint agent (log collection, file integrity monitoring, security configuration assessment, vulnerability detection, active response), large rule set, active community, no licence cost.

Known friction reported by operators: indexer resource use on small servers, cluster and multi-tenancy setup complexity, alert volume that needs tuning, limited native SOAR and no AI/MCP visibility, and offensive testing separated from daily operations.

### Shuffle, Tracecat and similar SOAR platforms

Strengths: visual or code-first workflow automation, many app integrations, good execution history.

Gaps for a small team: they automate but do not natively detect, store, or explain risk; the analyst still needs a separate SIEM and a separate case tool; approval semantics and blast-radius previews are often left to the workflow author; AI-agent activity is not a first-class data source.

### Commercial SIEM/XDR

Strengths: polished UX, managed content, broad connectors, support.

Tradeoffs: cost per endpoint or per gigabyte, cloud dependency or heavy data egress, limited air-gap operation, opaque detection and scoring, and AI oversight often sold as a separate module.

### AI-security and AI-SPM tools

Strengths: prompt and model monitoring, policy checks, sometimes red-teaming for LLM apps.

Gaps: they watch prompts and models, not the full agent, tool, MCP server, credential, and data path; they rarely correlate AI activity with endpoint, identity, and network evidence.

### Purple-team / breach-and-attack-simulation tools

Strengths: deep adversary emulation, ATT&CK mapping, reporting.

Gaps: they live outside daily SOC workflows; evidence and coverage are not shared with the SIEM and case data; small teams rarely run them continuously.

## Decisions (differentiator, problem, alternative, approach, success criterion, tradeoff)

| # | Differentiator | User problem | Alternative today | NYX4R4 approach | Measurable success criterion | Tradeoff / limitation |
|---|---|---|---|---|---|---|
| 1 | Unified event, asset, identity, case, and AI-agent context | Analysts pivot across four tools and lose evidence | SIEM + SOAR + AI tool stitched by hand | One schema and graph; alerts carry entity, asset, and identity context; cases link alerts, evidence, and timeline | An analyst opens one alert, sees risk factors, linked raw events, and opens a case without leaving the console | Breadth is shallower than a dedicated tool in each category |
| 2 | Native multi-tenancy and MSSP delegation | Service providers need per-client isolation | Separate deployments or complex cluster config | Tenant ID enforced on every query; super-admin context switch is explicit and audited; per-tenant rules, playbooks, audit chain | Tenant-isolation test passes; a second tenant sees zero alerts from the first | SQLite has no row-level security; isolation is application-enforced |
| 3 | AI/MCP security first-class | AI agents call tools with credentials and nobody sees the path | Prompt-only monitoring | AI-BOM, MCP allowlist with per-tool permissions, call trail, deterministic guardrail with reasons, audit on blocked calls | A blocked MCP call returns verdict, reason, and appears in the AI call trail and audit log | Guardrail is heuristic, not a complete injection defence; no runtime proxy in 0.1.0 |
| 4 | Shared evidence for Blue, Purple, and Red | Coverage measurement is disconnected from operations | Separate red-team reports | Coverage computed from published rules; purple planner produces reviewed steps tied to detections; all mode changes audited | Coverage report lists covered, partial, and gap techniques with the rules that map to them | NYX4R4 plans emulation; it does not execute techniques in 0.1.0 |
| 5 | Resource-aware profiles | Small teams cannot run a heavy stack | Multi-node Elastic/Wazuh clusters | Minimal/Standard/Performance profiles; single process + SQLite for small deployments; bounded queue; on-demand features | Runs on 4 CPU / 8 GB / 50 GB profile; health endpoint reports capacity and queue metrics | Single-node scale limits; PostgreSQL/ClickHouse path is roadmap |
| 6 | One-command install and guided onboarding | New admins need CLI guesswork | Manual multi-service setup | `install.sh` checks system, creates user, secrets, TLS, service; console wizard lists six steps with live status | New admin reaches a meaningful alert within 10 minutes using only the manual | Installer targets Linux + systemd; Windows uses WSL2 or Docker |
| 7 | Signed atomic updates with rollback | Updates break production | Manual upgrades with no rollback | Update channel status in console; manual verified bundle process documented; automatic signed rollout on roadmap | Operator can update and roll back with documented steps and audit entries | Not automatic in 0.1.0; no signed channel yet |
| 8 | Explainable risk and low-noise defaults | Analysts cannot explain why an alert ranked first | Opaque scores, alert storms | Multiply-factor risk with stored breakdown and plain-language explanation; dedup, grouping, suppression with expiry; baseline rules tuned against false positives list | Every alert shows its factors; repeated failures group into one alert with a count | Expert tuning still needed per environment |
| 9 | Complete in-product manual | Users leave the tool to learn | External docs only | Manual view inside the console plus 38-chapter written manual and runbooks | Every page explains its purpose in one sentence and links to guidance | Manual needs updates as features land |
| 10 | Source-available core with no paid dependency | Budget constraints | Commercial licences | Source-available license: use allowed, copying and redistribution not allowed; standard library agent; no required hosted service; no outbound calls by default | Fresh install works offline with zero paid accounts | Support and enterprise features are separate (open-core) |
| 11 | Typed actions with human approval | Automation can cause damage | Workflows with raw API or shell steps | Action catalog with impact levels; dry-run blast-radius preview; second-person approval; requester cannot self-approve; protected-asset warnings | A high-impact run stops for approval; the requester's own approval is refused; a second authorised user completes it | Fewer integrations than mature SOAR platforms |
| 12 | Honest limitation reporting | Vendors overclaim | Marketing claims | Verification report lists what is built, tested, and missing; every score and verdict has an explanation | Verification report matches the repository and test run | This limits marketing claims by design |

## Consequences

- The team maintains one platform and one schema. This gives unified context but increases the surface to test.
- Some capabilities are deliberately absent in 0.1.0 and named in `docs/VERIFICATION.md`. They stay on the roadmap with owners.
- All differentiators must keep a measurable criterion; when a criterion is not met, the feature is reported as incomplete.
