# Roadmap

Priorities follow the project order: safety and correctness, working workflows, documentation, hardening, scale, polish. Dates are not promises.

## 1.0.x — Stabilise the 1.0 single-node release

- Keep the regression suite green and add tests for each fix.
- Test the installer on real hosts for each package manager and init system.
- Validate the Docker image build and compose flow.
- Document every limitation in `docs/VERIFICATION.md`.
- OAuth 2.1 resource-indicator flow for remote MCP clients.
- Optional live MCP proxy for registered third-party servers.

## Post-1.0 — data plane, connectors, and scale

### Production data plane (was 0.2)

- PostgreSQL metadata store with migrations (same logical schema).
- ClickHouse event store with retention tiering (hot/warm/cold).
- NATS JetStream buffer between ingest and detection for durable backpressure.
- Valkey for sessions and rate limits so multiple API replicas work.
- mTLS for agents: per-agent certificates, rotation, revocation, signed config.
- Outbound notification connectors: SMTP, generic webhook, chat webhook.
- Signed update channel with health check and rollback.

### Connectors and analytics (was 0.3)

- Authenticated syslog transport and webhook ingestion.
- Cloud connectors: AWS CloudTrail/Guardian/GuardDuty, Azure/Entra, GCP audit, Microsoft 365.
- Network: Suricata EVE, Zeek, DNS, NetFlow.
- Threat intel: STIX/TAXII and MISP import with expiry and scoring.
- UEBA baselines: impossible travel, password spraying, rare process lineage, dormant accounts, service accounts.
- YARA scanning through a sandboxed worker.
- Vulnerability prioritisation with EPSS and CISA KEV data.

### AI-native assistance (was 0.4)

- Local model orchestration (Ollama / llama.cpp / OpenAI-compatible) with budgets, idle unload, and graceful failure.
- Agent roles with typed tools, shared evidence, and handoff records.
- Explainable triage summaries with citations to evidence; second reviewer for high-risk conclusions.
- AI behaviour baselines and drift alerts.
- Optional live MCP gateway proxy that enforces the registry for third-party servers at call time (the NYXARA MCP server itself shipped in 1.0.0).

### Scale and service-provider features (was 0.5)

- Kubernetes/Helm chart with resource profiles.
- MSSP delegated administration, client branding, cross-tenant reporting for authorised super admins.
- OpenSearch full-text search for large retention.
- Agent packages for Linux (deb/rpm), macOS, and Windows service.
- OT/IoT passive profile with safety warnings.

### Hardening and assurance beyond 1.0

- Independent security review and penetration test with published summary.
- Chaos and load tests with published SLO measurements.
- Post-quantum hybrid key exchange where the TLS stack supports it; documented migration plan.
- Signed release artifacts, SBOMs, reproducible builds.
- Windows agent and Windows console deployment guide (Docker Desktop/WSL2).
