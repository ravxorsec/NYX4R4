> Historical review. See [current claims](VERIFICATION.md).

# NYXARA 1.1 development review

**Disposition — evaluation only.** This tree supersedes the local working copy described in the [earlier verification report](VERIFICATION.md). It does not change the contents or terms of historical release archives.

## Run and check

Use the [Linux quick start](../README.md#quick-start-on-linux) on a disposable machine. Keep the training command’s explicit loopback listener. Use [the enrollment guide](../agent/collector/README.md) for the optional Go inventory collector and [syslog setup](syslog.md) for trusted relays. Start with the [user manual](user-manual.md) and [incident runbook](runbooks/incident-response.md).

- `GET /healthz` checks liveness. `GET /readyz` returns 503 if the tenant database cannot be queried or the data volume has less than 512 MiB free. This is an emergency threshold. Reserve space for retention and a full restore before use.
- Monitor `nyx4r4_disk_free_bytes`, the syslog queue depth and capacity, and changes in per-reason drop counters at `/api/metrics`. Ingest counts now include all committed event sources. Queue depth and capacity are instantaneous gauges. Restrict metrics at the proxy.
- Seven additional playbooks create a case and send a triage instruction for unusual travel, cloud exposure, exfiltration, credential compromise, ransomware, MCP drift and shadow AI. Review the preview before execution. They only coordinate investigation.
- For a passive OT evaluation, use a local relay receiving existing device logs. Do not install endpoint software on controllers or transmit test traffic to industrial networks. Review asset enrichment and offline inventory with the operator. OT safety validation and automated CVE matching are outside this build.

## MFA policy

Interactive sessions require TOTP enrollment after the initial password change. The server blocks protected API operations until enrollment completes. Store single-use recovery codes offline. Existing password-only accounts must enroll at their next access. The operator can explicitly select legacy optional MFA with `NYX4R4_REQUIRE_MFA=0` for isolated evaluation. This weakens access controls for all tenants. Agent tokens use a separate authentication path.

## Transport and import changes

Use an HTTPS origin without user information, path or query for the Python agent, MCP bridge and health checker. Local loopback HTTP is for evaluation only. Redirects and environment proxies are disabled for these clients. Supply the issuing certificate to `tools/doctor.py --ca PATH --url https://HOST:PORT`, `NYX4R4_CA_CERT` for the Python agent or `NYX4R4_CA_BUNDLE` for MCP. Use separate state for each agent origin. XML imports reject DTDs and entity declarations except the bare Nmap document type. Use a patched Python with archive data filters for offline extraction.

## Migration and recovery

The product name changes to RAVXOR NYXARA. The repository URL, `nyx4r4` service, module, data paths, environment prefix and endpoint identifiers stay stable. No migration to another engine is automatic. Keep a verified version-matched snapshot of application, database, evidence, keys and configuration. Use the [restore runbook](runbooks/backup-restore.md) on an isolated host before attempting an upgrade. Never point an older server at a newer database. Do not use the unsigned updater to promote a production build.

## Release gates

| Area | Remaining evidence or implementation |
|---|---|
| Storage and scale | SQLite is for evaluation. PostgreSQL, ClickHouse, replicated messaging, durable server queues, encrypted storage, HA, Helm, tenant restore and MSSP isolation assurance remain open. |
| Identity and fleet | Federation, managed mTLS enrollment, certificate rotation, kernel sensors, tamper resistance, signed policy, reliable deduplication and fleet upgrades remain open. |
| Detection and response | Existing YAML subsets, imported artifacts and local response state have limited scope. No full EDR, live cloud connectors, CSPM/CWPP suite, autonomous AI workforce or external containment guarantee. |
| Protection | Isolate the deployment. The hash chain needs external anchoring. Separate high-impact changes from automated modes. No offensive execution pack, credential capture or phishing delivery. |
| Quality | Accessibility conformance, sustained latency and availability, recovery targets, independent review, container and infrastructure scans, disaster drills and live provider testing are outstanding. |
| Supply chain | Require independent SBOM review, signing identity, image verification, offline trust roots, staged atomic installs and tested rollback. A checksum alone cannot establish provenance. |
| Cryptography | Inventory TLS clients and certificate lifetimes first. Pilot provider-supported hybrid handshakes and standardized signatures in an isolated compatibility matrix. Keep classical interoperability and a documented rollback. No post-quantum guarantee. |

## Agent delivery and recovery

The Python collector waits for the server to acknowledge the full batch before removing records. On an invalid response it keeps the pending records for retry. A lost response can produce duplicates. If the agent reports a damaged queue, stop it, make a private copy of the state directory and validate the JSON lines in buffer.jsonl before resuming. Do not publish that file. At capacity the oldest samples are discarded with a local warning.

The main branch is intended for evaluation. The historical v1.0.0 archive predates NYXARA. Verify the source revision and security review before deploying.
