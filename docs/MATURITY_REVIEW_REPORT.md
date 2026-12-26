# NYXARA operational review · 27 December 2026
Historical snapshot before the [service expansion](SERVICE_EXPANSION_AND_VAPT_REPORT.md). Counts and timings below refer to that earlier revision.

This report describes the main-branch change set. The latest version checked before publication was v1.5.2. No stable 2.0 tag is proposed. Database portability, independent assessment and release signing remain open. See [CI](https://github.com/ravxorsec/NYX4R4/actions/workflows/ci.yml) for commit-specific results and [Pages](https://ravxorsec.github.io/NYX4R4/) for the public presentation.

## Evidence by area

| Area | Delivered and checked | Boundary |
|---|---|---|
| A · Storage and recovery | Transactional PostgreSQL staging import for four record classes. Daily opt-in scratch restore checks SQLite integrity, file hashes and audit chains. Corrupt input raised one alert in two passes. | SQLite remains the only application backend. No complete PostgreSQL cutover or node recovery test. |
| B · Continuous validation | CI tests real ingest using labeled events. The optional daily evaluator runs bundled examples against tenant rule copies and reports missing or failed rules. | No external targets or live attack execution. Custom rules need separate fixtures. |
| C · Operations | Daily trends, per-alert clocks, case timing, shift notes, closure snapshots and a local pager relay. Ten new alerts map to five review procedures. | Pager tested with a simulated receiver. Suggestions outside these mappings use title hints and can fall back to the library. |
| D · Supply chain | Weekly checks, metadata and source similarity checks, deterministic runtime SBOM. | No external code corpus, mandatory signed commits or reproducible release certification. |
| E · Governance | Per-tenant retention settings and a scoped identity export and directory removal. | Case and audit periods are review thresholds. Historical erasure and legal compliance are outside this implementation. |
| F · API and provisioning | [Versioned schema](openapi-v1.json), installer preflight and experimental Terraform wrapper. | Terraform was unavailable for a full apply. Do not rely on it for updates. |
| G · Model trust | Tested missing, accepted and mismatched operator pins. Added a synthetic transfer-request check and tightened the guard. | No model signature validation or live model testing. |
| H · Performance | See the local experiment below. | No production throughput or availability guarantee. |
| I · Response safety | Three of twenty concurrent local changes succeeded with a limit of three. Global limit, pause, explicit reset, undo and stale-write rejection covered. | Applies to automatic case creation and local indicator changes. No automatic network isolation or external firewall rollback. |
| J · Coverage | 245 rules with distinct firing positions on the replay corpus. 105 playbook files yield 40 workflow families. | Semantic similarity can remain. Preserve existing keys for integrations. |
| K · Usability | Basic and Advanced navigation, emergency pause, shift notes and manual feedback checked in Chromium. | Tier preference does not replace RBAC. |
| L · External review | [Evidence package](AUDIT_READINESS.md) links architecture, threat model, SBOM and review history. | Internal checks only. |
| M · Feedback | Optional in-memory counts, preview and manual disclosure. Issue templates route to needs-triage. | No background upload. Best-effort response. |
| N · Stability | Unreleased changelog and maintenance terms. | No new stable release or signed tag. |
| O · Quality | [Findings](PENTEST_FINDINGS_FINAL.md), 17 doctor checks, library harness, scanner review and browser checks. | No exploit testing or independent penetration test. |
| P · Publication | Updated console screenshots, guides, operator hub and site counts. | Consult the linked workflow for the actual published revision. |

## Library expansion

Ten original test-quality rules examine recovery vault changes, offsite replica loss, cross-account snapshot sharing, backup transfers, workload credentials, administrator grants, build provenance, dependency resolution, anonymous object downloads and stale sharing links. These require enriched records. See the [scenario index](MASSIVE_EXPANSION_REPORT.md) for each event contract and playbook. Five workflows create evidence tasks. Approval and notification steps remain subject to the typed catalog. The new test runs each matching alert through its own preview.

On the labeled per-rule fixtures, 245 true positives, 1,691 true negatives, zero false positives and zero false negatives give 100% precision and recall. This measures authored acceptance examples only. The separate cross-replay inventory checks duplicate firing positions. The family count ignores step order and task wording. Neither result measures field accuracy.

## Local measurement

Run PYTHONPATH=backend python tools/measure_node.py on Linux from a disposable checkout with installed dependencies. The program initializes a temporary SQLite store, submits 10,000 benign inventory events sequentially across 30 hosts, verifies the row count, runs 60 host searches capped at 100 results and checks a fresh backup. Initialization and archive creation are outside the timed ingest interval.

On an Intel Core i5-6200U with Python 3.12.16 and SQLite 3.54.1, the expanded build processed 747 events/s in 13.39 seconds using 12.86 process CPU seconds. Median search took 8.17 ms and nearest-rank p95 was 16.76 ms. Peak process RSS was 107,988 KiB. The two-member scratch archive check took 0.50 seconds. This short run excludes HTTP transport, concurrent users, alert-heavy workloads, remote storage and full service restoration. A longer expanded run was interrupted and excluded.

## Repeat checks

Run python -m pytest tests -q, python tools/quality_inventory.py and python tools/validate_content.py. The [workflow](../.github/workflows/ci.yml) defines platform and scanner gates. Recheck the release artifacts separately before relying on a tag.

### Recheck notes

The first CI staging fixture lacked the event_id field used to create a message reference. The corrected fixture supplies it and checks the message reference, Unicode content and tenant exclusion in PostgreSQL. Local browser checks covered four layout widths, the guided demo, FAQ, navigation history and estimator controls. A local full-suite run before the ten-rule extension passed 400 checks with one platform skip. The expanded local run was interrupted. Use the pull request and main workflows for the complete expanded-suite results.
