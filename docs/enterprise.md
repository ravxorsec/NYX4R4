# Site acceptance and recovery

Use one node per trust boundary. A bank or large SOC can evaluate a restricted log replica without delegating enforcement. Record queue drops, disk growth, search p95 and alert delay under replay at twice expected peak. Stop onboarding when retention or latency targets fail. For a tenant, a super admin can PATCH /api/tenants/{id} with `{"settings":{"api_events_per_minute":30000}}`. The UTC-minute limit applies across `/api/ingest`, console and API artifact imports, and MCP imports. Count parsed events, not files. Retry HTTP 429 after `Retry-After`. Restrict other sources upstream.

## Scale rehearsal

1. Freeze writes and take a consistent SQLite backup. Keep restricted copies on encrypted storage. Run `python3 tools/stage_tenant.py TENANT ./export --snapshot /secure/nyx4r4.db` then `python3 tools/stage_tenant.py TENANT ./export`. Validate tenant IDs, counts and hashes against the original. Protect the manifest separately.
2. The following is a design for a future adapter. Load assets, alerts and incidents into staging PostgreSQL tables with composite tenant keys, forced row security and a non-owner service role. Load immutable events into tenant-partitioned ClickHouse with row policies. Separate JetStream subjects and ACLs by tenant. Deduplicate stable message IDs on durable writes before acknowledgment.
3. Require negative cross-tenant tests, duplicate replay, missing-message reconciliation and failover drills. Compare daily counts and alert IDs to the frozen source. No production cutover is supported. Keep SQLite authoritative. Discard staging on mismatch. The export omits users, keys and other configuration.

## Recovery drill

Target RPO 24 hours and RTO 60 minutes for an evaluation node. Take encrypted daily backups and a pre-upgrade snapshot. Escrow secrets separately. On an isolated host restore matching software and configuration, verify archive hashes and SQLite integrity, then compare latest events, audit linkage and tenant counts. Check /healthz and /readyz and log in with MFA. Record oldest lost write and time to analyst access. A snapshot integrity test alone cannot establish these targets. Drain collectors for upgrades. Restore the previous binary and matching data together on failure. Rolling upgrades require a future replicated backend.

## Industrial and offline boundaries

Import copied Zeek or Suricata logs through a one-way transfer. Check protocol and both endpoint tags before accepting data. Tag known assets ot, ics, scada, industrial or monitor-only in advance. Missing or ambiguous metadata can defeat classification. Disable active integrations and block control-plane traffic at the network boundary. Never probe controllers. Require engineering, safety and legal approval for any site use.

Verify the release SHA256SUMS with `gh attestation verify SHA256SUMS --repo ravxorsec/NYX4R4` on a connected verification station, then verify the archive against the authenticated index. Transfer the Linux amd64 Python 3.12 bundle, extract, enter nyx4r4-offline and run `sha256sum -c SHA256SUMS`, then `sudo bash install.sh --offline . --check` and `sudo bash install.sh --offline .`. Keep outbound traffic denied. Disable feeds, webhooks, SMTP, external models and update checks. Recheck after every configuration change. No model weights are required.

## Cryptography and evidence

Test OPENSSL_CONF pointing to [hybrid-tls.cnf](../deploy/hybrid-tls.cnf) on a staging service using a compatible OpenSSL. Confirm the negotiated group with s_client and the actual TLS terminator. Classical fallback remains enabled. [Manifest signatures](ai-automation.md) are separate. Rotate keys under dual control. Neither release identity nor every TLS peer has migrated.

| Review scope | Evidence starting point | Operator evidence still needed |
|---|---|---|
| NIST CSF 2.0, CIS v8, ISO 27001:2022, SOC 2 | [Detection content](../detections), [operations](administration.md) | Risk ownership, change approvals and periodic access reviews |
| ISO 27017/27018, GDPR, HIPAA | [Tenant checks](../tests/test_enterprise.py), [data handling](deception.md) | Processor contracts, lawful basis, retention and breach procedures |
| NIST 800-53, [800-171 r3](https://csrc.nist.gov/pubs/sp/800/171/r3/final), CMMC 2.0, PCI DSS 4.0 | [Access controls](../backend/nyx4r4/auth.py), [security tests](../tests/test_security_audit.py) | Scoped system boundary, compensating controls and assessor validation |
| [NIS2](https://eur-lex.europa.eu/eli/dir/2022/2555/oj/eng), [DORA](https://eur-lex.europa.eu/eli/reg/2022/2554/oj/eng), regional banking and cyber-law references | [Readiness mappings](../backend/nyx4r4/compliance.py), recovery drill above | Local counsel must confirm applicability, current instruments, notification clocks and resilience testing |

Treat historical Bangladesh legal references as review prompts. A matching event cannot establish compliance.
