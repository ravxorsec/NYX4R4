# Verification matrix · 1.1.1

This is the current claims register. Earlier reviews describe earlier builds. Use a single Linux node for evaluation. Validate workload, retention and access boundaries before trusting live data.

The inventory contains 38 detections, 13 playbooks, 21 artifact parsers, 13 roles, 8 MCP tools and 39 manual chapters. Run `python tools/validate_content.py` and `python -m pytest -q tests` from the checkout. The release suite collects 281 tests.

| Implemented | Tested evidence | Not built or unverified |
|---|---|---|
| [Fusion Center](fusion.md), log profiles, response metrics, team routing, cold storage | [Synthetic sources, lifecycle and negative tests](../tests/test_fusion.py), browser planner | Hardware certification, automatic repair, real archive performance and measured field error rates |
| [Administration integrity](administration.md) | [Rollback and policy tests](../tests/test_admin_integrity.py) | Prior audit records remain unchanged |
| Single SQLite node, HTTPS, MFA, RBAC and tenant filtering | [Suite](../tests), synthetic Chromium login and 29 views, four viewport sizes | Cluster, independent adversarial audit, exhaustive isolation proof |
| Per-tenant API budgets, suspended tenant checks, scoped API keys, tenant report names, audited administrator access | [Regression cases](../tests/test_enterprise.py) | Dedicated CPU, storage and per-source quotas, custom report themes |
| Normalization, correlation, hunting, evidence, approval-bound playbooks | Positive and negative fixtures, concurrent claim drill | Sustained production EPS, arbitrary endpoint containment |
| [Canaries](deception.md), passive OT tagging and response restrictions | Synthetic HTTP, imported DNS and sensor records | Authoritative DNS server, resolver tracing, industrial safety validation |
| AI shutdown, injection filters, key-level MCP anomalies, optional manifest verification | Encoded and indirect inputs, changed manifests, local OpenSSL trials | Universal injection prevention, signed-by-default inventory, session-level behavioral model |
| [Snapshot export and recovery](enterprise.md) | Tenant export verification, local backup integrity and synthetic restore | Live PostgreSQL, ClickHouse, JetStream, HA failover and recovery SLA |
| Offline installation and optional hybrid TLS policy | Network-isolated Debian 13 amd64 with Python 3.12, local hybrid and classical handshakes | Universal zero-egress guarantee, all distributions, post-quantum trust chain |
| Blue monitoring, Purple simulations, authorization records | Local synthetic data and refusal checks | Red execution and signed capability loader are absent |

## Release checks

The [pipeline](../.github/workflows/ci.yml) runs unit and integration tests, collector checks and the [security gate](../tools/security_gate.sh). Browser, backup, container and isolated installer drills are separate. Three historical synthetic credentials have exact fingerprint exclusions. Review any new match. Scanners have coverage limits. Inspect findings and dependency age again before deployment. Framework labels are evidence aids and confer no certification.
