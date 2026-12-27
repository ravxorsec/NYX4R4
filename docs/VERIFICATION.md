# Verification matrix · 1.5.2

See [library checks on main](MASSIVE_EXPANSION_REPORT.md) and [tagged release checks](FINAL_CLEANUP_REPORT.md). Earlier measurements below retain their original scope.

This is the current claims register. Earlier reviews describe earlier builds. Use a single Linux node for evaluation. Validate workload, retention and access boundaries before trusting live data.

The inventory contains 265 detections, 113 playbooks (44 workflow families), 31 artifact parsers, 13 roles, 8 MCP tools and 39 manual chapters. Run `python tools/validate_content.py` and `python -m pytest -q tests` from the checkout. The [scenario checklist](MASTER_CHECKLIST.md) lists 391 test cases on main, including the three reporting regressions added in 1.5.2.

See [feature checks](FEATURE_VERIFICATION.md) and [security review](SECURITY_REVIEW.md) for 1.3 changes. The distribution matrix below records historical 1.2 runs.

| Implemented | Tested evidence | Not built or unverified |
|---|---|---|
| [Fusion Center](fusion.md), log profiles, response metrics, team routing, cold storage | [Synthetic sources, lifecycle and negative tests](../tests/test_fusion.py), browser planner | Hardware certification, automatic repair, real archive performance and measured field error rates |
| [Administration integrity](administration.md) | [Rollback and policy tests](../tests/test_admin_integrity.py) | Prior audit records remain unchanged |
| Single SQLite node, HTTPS, MFA, RBAC and tenant filtering | [Suite](../tests), synthetic Chromium login and 29 views, four viewport sizes | Cluster, independent adversarial audit, exhaustive isolation proof |
| Per-tenant API budgets, suspended tenant checks, scoped API keys, tenant report names, audited administrator access | [Tenant tests](../tests/test_enterprise.py), [artifact intake](../tests/test_tool_parsers.py) and [MCP](../tests/test_mcp.py) | Dedicated CPU, storage and per-source quotas, custom report themes |
| Normalization, correlation, hunting, evidence, approval-bound playbooks | Positive and negative fixtures, concurrent claim drill | Sustained production EPS, arbitrary endpoint containment |
| [Canaries](deception.md), passive OT tagging and response restrictions | Synthetic HTTP, imported DNS and sensor records | Authoritative DNS server, resolver tracing, industrial safety validation |
| AI shutdown, injection filters, key-level MCP anomalies, optional manifest verification | Encoded and indirect inputs, changed manifests, local OpenSSL trials | Universal injection prevention, signed-by-default inventory, session-level behavioral model |
| [Snapshot export and recovery](enterprise.md) | Tenant export verification, local backup integrity and synthetic restore | Live PostgreSQL, ClickHouse, JetStream, HA failover and recovery SLA |
| Offline installation and optional hybrid TLS policy | Network-isolated Debian 13 amd64 with Python 3.12, local hybrid and classical handshakes | Universal zero-egress guarantee, all distributions, post-quantum trust chain |
| Coverage and local validation | Synthetic replay and checklist generation | Mapping alone cannot establish field coverage |

## Release checks

The [pipeline](../.github/workflows/ci.yml) runs unit and integration tests, collector checks and the [security gate](../tools/security_gate.sh). Browser, backup, container and isolated installer drills are separate. Three historical synthetic credentials have exact fingerprint exclusions. Review any new match. Scanners have coverage limits. Inspect findings and dependency age again before deployment. Framework labels are evidence aids and confer no certification.

## 1.2 evaluation boundaries

| Area | Evidence in this release | Deferred work and reason |
|---|---|---|
| Survey | [Comparison](competitive-analysis.md), [sources](third-party.md), [decision](adr/0005-replay.md) | No copied rule packs, dashboards or executables. Licensing and local relevance need individual review. |
| Detection | [Synthetic gate](../tests/test_quality.py) exercises all bundled YAML, the offline Sigma subset and tenant-filtered arrival sampling. [Interpretation](detection-guide.md) | Comprehensive Sigma semantics, larger attack and benign corpora, feedback tuning, expiring per-rule exceptions, peer and seasonal UEBA, full incident fusion and field confidence calibration require labeled local data. No guaranteed detection rates. Persistent source inventory, gap alerts and parser health rates need reliable emitter IDs. |
| Ingestion | LEEF 1 and 2 plus scalar JSON aliases, guarded XML and malformed input trials across the artifact dispatch table | No full ECS or OCSF round trip, native binary EVTX, exhaustive property tests, vendor-certified firewall, cloud, identity or satellite connectors. Need authorized fixtures and schema contracts. |
| Operations | Existing cases, fleet, indicators, playbooks, export and local SQLite remain in place. Arrival index added on startup. | Rich agent v0.3 inventory, mTLS rotation, signed rollout, evidence custody, extended SLA automation, TAXII and bidirectional sync, automatic retrospective searches, CVE prioritization, Git rollback, reliable ticket and notification adapters and replaceable distributed storage require integration labs, recovery testing and credentials. |
| AI | Global task denial plus [existing policy controls](ai-automation.md) | No new hosted provider, per-tenant provider enforcement, guaranteed PII removal, automatic query execution, generated regression suites, event-grounded accuracy or hallucination benchmark. These require explicit egress review, model versions and ground truth. |
| Security | Hash-locked runtime, strict XML reader, session bootstrap, [transport limits](pqc.md) | Federation, passkeys, stronger session binding, universal key rotation, field encryption, independent audit anchoring and post-quantum signatures need identity, KMS, recovery and issuer infrastructure. Development tools and OS packages have separate release cycles. Readiness mappings confer no certification. |
| Console | Server-saved themes, accent presets and picker, setup guidance, searchable navigation and replay evidence. Browser trials are manual. | Complete Bangla and RTL localization, full icon replacement, guaranteed flash-free rendering and WCAG AA across every chart need language and accessibility review. |
| Delivery | [CI](../.github/workflows/ci.yml), isolated installer checks and signed checksum provenance when the release workflow succeeds | No four-distribution VM certification, sustained EPS or HA guarantee. A working container cannot validate host init systems. Coverage and remaining scan findings are reported separately. |

### Measurement context

On the 1.2 review candidate, a single Python process submitted 1,000 synthetic generic events to ingest_event on a fresh local SQLite database with AI off. In one run it processed 652 events per second with a 2.07 ms p95 call time. The row count was 1,000 and integrity_check returned ok. This excludes transport, concurrent queries, replication, and sustained disk pressure. Size a deployment from its own representative replay.

The installer ran in disposable Debian 13, Ubuntu 24.04, Fedora 44 and Python 3.12 Alpine containers. Debian used the offline bundle with only loopback. Fedora required util-linux for the service account switch. Alpine required Bash and the dedicated group fix. An isolated named volume preserved the test tenant and valid SQLite backup through upgrade, rollback and re-upgrade between 1.1.2 and 1.2.0. Host boot integration remains unverified.
