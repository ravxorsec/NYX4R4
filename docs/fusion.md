# Fusion Center operator guide

## Start a shift

1. Sign in with MFA. Under **Users & roles**, give each investigator a named account and the minimum role needed. A team label never grants permissions.
2. In **Fusion Center**, administrators select an active investigator, supply a team and choose **Set team**. Each person has one current routing label. Use **Only unassigned** and severity to narrow the shift queue.
3. Review the original alert, affected assets, risk breakdown and related evidence in **Alerts**. The escalation queue lists up to 25 overdue open alerts ordered by risk. The thresholds are 15 minutes for critical, 60 for high and 240 for others. Select the receiving investigator and confirm **Escalate**. Verify the new owner and audit note. Refresh after a competing change. Confirm acceptance out of band. Assignment alone does not page the person.
4. Claim, triage and resolve with a note. Record a false positive only after reviewing the evidence. Retest any tuning with known positive and negative events before publishing.

Response means cover the latest 500 matching alerts. MTTD uses the first available linked event timestamp through alert creation. Clock skew, grouping and retention can bias it. MTTA ends at first claim, triage, investigation or disposition. Assignment ends at the first owner or claim. MTTR ends at the first resolved or closed status. Missing endpoints are excluded. Reopening does not reset these clocks.

Enter independently labeled replay counts in the evaluation panel. Detection rate is TP/(TP+FN), FPR is FP/(FP+TN) and FNR is FN/(TP+FN). With 9, 1, 9, 1 respectively the display reads 90%, 10%, 10%. Zero denominators are undefined. These inputs stay in the browser. An alert queue cannot reveal undetected incidents by itself.

## Validate a source

Map each sender using the [syslog guide](syslog.md) or a tenant API key. Prefer a dedicated forwarder and protected transport. Never use log fields for authentication. Start with a single redacted record and confirm tenant, time zone, severity and sender. For example, submit this body to POST /api/ingest with X-API-Key over TLS.

```json
{"events":[{"event_type":"custom","severity":4,"data":{"message":"firewall src=192.0.2.7 dst=198.51.100.8 action=deny"}}]}
```

Hunt for `family=network action=deny`, then compare raw and normalized fields. Inspect recent format counts in Fusion Center. The view shows up to 30 groups in the latest 1,000 events. Check an exact IP, hash or domain under **Tenant intelligence**. POST /api/fusion/intel with `{"value":"192.0.2.7"}` uses the same active tenant inventory. No match means unknown. It sends no indicator to a third party.

| Source | Collection and test boundary |
|---|---|
| Firewall, router, switch, home gateway, Wi-Fi AP | Forward RFC 3164/5424 or export supported text through a collector. Check observer IP separately from reported client IP. Devices lacking export need an upstream sensor. |
| VPN, Exchange, web, database, commerce, domain controller | Use authorized server logs. Test a sanitized login, request or transaction outcome. Remove tokens, message bodies and payment data at the collector. Product names and event codes are hints only. |
| PLC, satellite link, radio, PBX or modem | Use copied logs from passive sensors or management exports. Pre-tag protected assets. No active query, RF decoding, control commands or firmware integration. |
| Custom application | Wrap flat JSON, simple key-value or CEF extension text in data.message. Preserve a fixture for ambiguous delimiters. Escaped CEF, nested and binary formats may require vendor decoding upstream. |

The parser reads at most 8,192 characters and infers family from the first 512 characters. Treat inferred labels as untrusted. Unknown text is retained. If NYX4R4_LOG_ADVICE=1, a loopback model is configured and AI is enabled, opening Fusion Center as an investigator can request advice for an unknown text record among the last 100 events. Only a masked delimiter pattern reaches the model. One request runs at a time and each tenant gets three per minute. The checklist remains available without a model. Review suggestions in staging. No model changes parsers, configuration or containment automatically.

## Storage and recovery

1. Use the [capacity planner](https://ravxorsec.github.io/NYX4R4/#planner). Compare actual growth and peak load with estimates. Reserve space for indexes, WAL, exports and backups.
2. Set hot event days in **Settings**. Without an archive policy, ordinary retention deletes expired records. The monitored cold backup folder is a separate feature.
3. Before enabling archival, provision a dedicated encrypted local filesystem with a service-owned mount point. Restrict modification to the service and trusted administrators. Set NYX4R4_ARCHIVE_SSD, NYX4R4_ARCHIVE_HDD or NYX4R4_ARCHIVE_OTHER to the absolute mount point and restart. The Linux rotational flag is a hint. Virtual storage may report unknown. Nothing is formatted.
4. As super admin select the approved mount and cold duration in **Fusion Center**. Confirm only after reviewing legal holds. Shortening the duration affects existing archives there. A changed mount leaves the old files under manual management.
5. Maintenance verifies and syncs up to 100 expired events per tenant per tick before deleting those hot rows. A missing configured mount pauses event deletion. Inspect archive.unavailable, archive.write and archive.expire in Audit. At steady state the batch must exceed arrivals per tick. Monitor backlog and disk independently. This bounded pilot is unsuitable for high EPS. Closed alert retention is independent.
6. Copy the tenant gzip JSONL file into a restricted workspace. Check its SHA-256 against the archive.write audit target and run gzip -t. Review decompressed rows offline. Cold expiry requires both an expired file timestamp and a matching expired scheduler write record in the tenant audit log. Missing records preserve files for manual review. Preserve timestamps on restore. This is neither immutable storage nor a complete database backup. Keep separate tested backups.

## Remote analysts

Terminate a managed VPN at an approved gateway. Use unique device keys, revoke lost peers, restrict routes and firewall rules to the HTTPS proxy and deny access to management networks. Keep the backend on loopback behind the proxy. Require certificate validation, MFA, a short session and a separate scoped ingest key for collectors. Do not expose UDP syslog or port 9999 to the internet. Test access on and off the tunnel, then revoke a test peer and verify access stops. VPN provisioning and endpoint posture enforcement remain external.
