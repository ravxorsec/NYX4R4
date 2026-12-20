# NYXARA 1.5.1 verification

The [master checklist](MASTER_CHECKLIST.md) is the full companion register. It consolidates the supplied history and links the executed scenarios. Scope is a single-node evaluation. Missing evidence and superseded requests remain visible. A complete enterprise deployment has not been established.

## Measurement

| Evaluation | TP | FP | TN | FN | Precision | Recall | FPR | FNR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 38 bundled rules before and after | 38 | 0 | 232 | 0 | 100% | 100% | 0% | 0% |
| Original 18 behavior examples before and after | 9 | 0 | 9 | 0 | 100% | 100% | 0% | 0% |
| Expanded 26 examples on 26bf7d8 | 9 | 1 | 12 | 4 | 90% | 69.23% | 7.69% | 30.77% |
| Same 26 examples on 1.5.1 | 13 | 0 | 13 | 0 | 100% | 100% | 0% | 0% |

The baseline ran the previous detector against the same eight added examples before tuning. These cases exercise path truncation, alternate process fields, nested ancestry and a novelty flag. Each rule replay labels the final positive event and treats earlier context as negative. FPR divides false positives by all negatives. FNR divides misses by all positives. These are small in-sample regression checks. They do not measure production accuracy, AI authorship or detection of real polymorphic binaries. No malware was executed.

## Findings and changes

- Anonymous login failures could trigger an account threshold or complete a sequence across unrelated hosts. Both reproductions went from one false alert to zero. Group keys must exist. Keep the source-based rule for events with addresses. Risk and suppression were exercised without reducing production thresholds.
- Process ancestry now recognizes normalized and alternate fields and checks the full basename. UTC windows exclude later observations during backfill. Historical IP checks no longer truncate at 100 distinct addresses. Missing timestamps that cannot be parsed cannot by themselves justify an off-hours alert.
- Hunt now respects numeric equality, upper bounds and negation. Use >= for minimum severity. Asset and identity pivots use stored row IDs. Indicator matching checks type and expiry. Exposure searches ignore expired records.
- Scheduled imports pause on shared databases. Use authenticated per-tenant import. Files carry separate byte and decoded-text receipts. Linked files are excluded. Failed uploads retain earlier evidence instead of overwriting it.
- The agent compares bounded content as well as metadata and handles UTF-16 byte order marks. Reinstall the updated agent for this feature. AI input screening normalizes encoded instructions and masks email in the redacted preview.
- The shift handover adds arrival skew, detector workload, deadlines, response backlog, AI and MCP outcomes, stale inventory, agent health, exposure summaries, indicator expiry and selected framework gaps. Network, decoy, coverage, AI and compliance data now reach structured exports. Open-case lists exclude resolved records. CSV handling protects whitespace-prefixed formulas.
- The website uses a refreshed synthetic AI screenshot, updated limitations and links to the checklist. The operator hub explains the migration and reporting changes.

## Execution evidence

332 baseline and 343 final tests passed in five local batches with PowerShell on PATH. The added [regressions](../tests/test_master.py) include cross-tenant checks and four handover formats. Chromium visited 29 Training views, changed and cleared filters and generated a handover with no recorded page or console errors. Preview checks exercised four widths. A Linux amd64 Python 3.12 container installed offline through a pseudo-terminal. The printed password matched the generated file. The first preflight correctly rejected a test folder missing its checksum manifest.

Doctor passed 17 checks. Ruff E9/F, mypy on the backend, JavaScript syntax and warning-level ShellCheck passed. The dependency audit and Trivy image scan reported no known vulnerabilities. No third-party code was copied. Review the [CI run history](https://github.com/ravxorsec/NYX4R4/actions) and [release](https://github.com/ravxorsec/NYX4R4/releases/tag/v1.5.1) for final post-commit gates.

## Security review and limits

Local tests exercised login and recovery, access checks, tenant isolation, hunt field validation, URL policy, AI and MCP scope and denials. Bounded malformed inputs completed across 21 parsers (4,200 cases) and 200 syslog inputs. This was a defensive regression review, not a penetration test.

Bandit reported 26 low and 22 medium findings, zero high. The 14 constructed SQL warnings warrant review when modifying field lists. The new filter operators come from fixed choices and values use bindings. B104 is an address exclusion list, B108 a replay fixture and B506 a strict SafeLoader subclass. The five URL warnings include local developer tooling, outbound provider and update code. Restrict egress and verify release provenance. Low findings include subprocess, exception handling and literal heuristics. No blanket waiver is granted.

Semgrep reported five advisories. The agent directory uses owner-only mode 0700. The remaining four are URL opens in the breach and update clients. A fixed provider origin and release-origin checks reduce exposure. Redirect and network policy still require review in each deployment. Static analysis is not clean.

GitHub returned owner type User and permission read for Pranto-Sec. The two maintainers have unequal access. No account transfer or privilege change was attempted. Other gaps include native service installation across operating systems, live providers and model accuracy, production load, HA, endpoint response enforcement and independent accessibility review. The post-release evidence below supersedes the pending publication entries in the immutable tag.

## Post-release verification

[Pull request 21](https://github.com/ravxorsec/NYX4R4/pull/21) merged as bf56f77. [Main CI](https://github.com/ravxorsec/NYX4R4/actions/runs/50629750605), native Windows enrollment, [Pages deployment](https://github.com/ravxorsec/NYX4R4/actions/runs/50629749115) and the release checksum workflow passed. Gitleaks scanned the complete local Git history. Trivy found no known package vulnerabilities in the source or image.

All six release asset digests matched locally. The three public archives and two SBOMs matched the downloaded checksum index. GitHub verified the attestation for the index. The live site and its images matched the source. Browser checks covered the planner, four widths, theme controls and README images. All 47 public link destinations returned HTTP 200.

The extracted offline bundle installed in Training, Managed SOC, Hybrid, In-house, Air-gapped and Cloud profiles in isolated Linux amd64 Python 3.12 containers. Each had only loopback and returned 200 on both health endpoints. Switching images from 1.5.0 to 1.5.1 and back preserved a synthetic event and passed database integrity checks. A separate Deployment instance denied eight signed-out API reads and rejected CLI seeding with the demo flag enabled.

The local pilot retained its existing loopback-only binding. The database backup passed integrity verification before the switch. HTTPS readiness briefly reset during startup, then stabilized. The 1.5.1 database probe, container health check and both HTTP endpoints passed. All 136 runtime files matched the release.

## Reproduction

Run with the repository dependencies and PowerShell installed.

```sh
python -m pytest -q tests
python tools/validate_content.py
PYTHONPATH=backend python -c 'from nyx4r4 import behavior,replay; print(behavior.evaluate()); print({k:sum(r[k] for r in replay.bundled().values()) for k in ("tp","fp","tn","fn")})'
```
