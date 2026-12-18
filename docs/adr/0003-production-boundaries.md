# ADR 0003 — NYXARA production boundaries

Accepted for the development branch on 2026-12-19. Read with [the alternatives matrix](0001-competitive-gap.md) and [the threat model](../threat-model.md).

Use the existing protected repository and keep the service name, database path, environment prefix and Python imports stable. The product name changes to RAVXOR NYXARA. The owner authorized Apache-2.0 for the core. Preserve third-party notices. A new version must sort after v1.0.0 to avoid downgrading installed clients.

| Problem | Alternative | Decision and test | Cost or limit |
|---|---|---|---|
| One operator must restore service | Independent PostgreSQL, ClickHouse and JetStream tiers | Keep SQLite for evaluation. Require a restore drill and measured ingest lag before admitting production workloads. | Single failure domain, no HA |
| A collector can send another tenant's data | Shared ingestion key | Bind each enrolled host to a tenant token, reject a revoked token, require HTTPS for the new Go collector and support client certificates at the edge. | PKI remains operator managed |
| Service health can mask ingestion loss | Process-only probes | Report queue occupancy, drops and disk space. Exercise overflow and check readiness separately. | UDP delivery is inherently lossy |
| Response can cause disruption | Autonomous high-impact actions | Keep planning and synthetic coverage tests. Require a second reviewer for impactful playbook steps. | Response is slower |
| An unsigned build could become a trusted update | Automatic release on tag | Require reviewed code, signing identity, verified artifacts and rollback drill before promoting a build. | Manual release gate |

The existing competitive comparison describes design hypotheses. It is not a benchmark or a claim that other products lack these capabilities.
