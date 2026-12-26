# NYXARA operator hub

[Requirements](MASTER_CHECKLIST.md) · [Current checks](VERIFICATION.md) · [Defensive review](PENTEST_FINDINGS.md) · [Security review history](SECURITY_REVIEW.md)

[Detection expansion, test results and exclusions](MASSIVE_EXPANSION_REPORT.md)

## Guide directory

| Task | References |
|---|---|
| Start and administer | [Installation](installation.md) · [Advanced setup](SETUP-GUIDE.md) · [Manual](user-manual.md) · [Administration](administration.md) · [Browser trust](ca-install.md) |
| Connect sources | [API](api.md) · [Syslog](syslog.md) · [Artifact formats](tool-integrations.md) · [Defense and integrations](defense.md) |
| Investigate | [Detection guide](detection-guide.md) · [Fusion Center](fusion.md) · [Playbooks](soar-guide.md) · [Deception](deception.md) · [Exposure checks](osint.md) |
| Govern AI | [AI security](ai-security.md) · [Automation](ai-automation.md) · [MCP](mcp.md) |
| Operate safely | [Hardening](runbooks/hardening.md) · [Backups](runbooks/backup-restore.md) · [Updates](runbooks/upgrade.md) · [Troubleshooting](troubleshooting.md) |
| Evaluate scope | [Architecture](architecture.md) · [Verification](VERIFICATION.md) · [Comparison](competitive-analysis.md) · [Exercise safety](detection-validation.md) · [Roadmap](../ROADMAP.md) · [Changelog](../CHANGELOG.md) |

## Start here

1. Choose [Linux, Docker or offline setup](installation.md). Use Training for built-in simulations. Deployment rejects the seed and simulated hit routes. An authenticated log sender can still supply inaccurate data.
2. Follow [first login and MFA](user-manual.md). Edit the organization name in Settings. Verify the console certificate before sending an enrollment token.
3. Generate a fresh installer in Agents. The server URL must be reachable from the destination. Leave the host override empty for portable use. Retire older Windows scripts. An enrollment error naming hostname means the submitted name failed validation. A consumed token requires a new installer.
4. Check Fusion Center. Grouping uses the recorded site. An authorized super administrator may switch organization context for the monitoring view. Check the active organization before investigating.

## Operate a shift

- **Alerts and Detections** — combine exact filters, share the URL privately and use Clear to reset. Event criteria must match one retained linked event. Missing evidence can exclude a rule. See the [API](api.md).
- **Settings** — enter exact agent hostnames for missed heartbeats and service names for forwarded start and stop events. Set the outage interval in minutes. Maintenance must run. Investigate clock drift, network loss and stopped agents before declaring an outage.
- **Repeat alarm** — choose critical, high, medium or off per browser account. The open signed-in console checks every 15 seconds. Enable sound and interact with the page for audio. Claim or triage each new unassigned alert to acknowledge it. Background tabs can delay reminders.
- **DLP** — on the endpoint, set NYX4R4_DLP_FILES in the standard agent service environment to a JSON array of approved absolute filenames, for example ["/srv/approved/test.txt"]. Restart that agent and wait for a heartbeat. Select the agent and files in DLP and save. The local check reads up to 64 KiB per file for selected patterns. Treat filenames and findings as sensitive. No file browser or full disk scan is provided.
- **Compliance** — select frameworks and save. Review inventory and recent telemetry by host. A gap indicates missing evidence. Check manual items with the control owner. These indicators cannot establish certification.
- **Investigation** — [detection guide](detection-guide.md), [artifact formats](tool-integrations.md), [AI assistance](ai-automation.md), [response limits](soar-guide.md).

## Create a handover

In Reports, generate **SOC shift handover**. Select Download to save the full file. Open the original from History when reviewing an earlier shift. The arrivals table counts the last 24 hours by ingestion time, so an old imported record can appear today. Check clock differences before treating a gap as an outage. Other totals use retained data. Confirm pending approvals with the reviewer. Investigate framework gaps with the evidence owner.

In Hunt, use `severity<=3` for lower numeric severities, `severity=7` for exactly seven, and `asset.id=<id>` to pivot across a host's events. Existing equality queries that relied on the old minimum behavior should use `>=`. Named values map to 0, 1, 4, 7 and 9 from informational to critical.

## Maintain the service

Use the [setup reference](SETUP-GUIDE.md) for proxy and maintenance commands, the [manual](user-manual.md) for backup and recovery and the [verification register](CLAIM_VERIFICATION.md) before relying on an integration.

## Verification history

Use [the cleanup report](FINAL_CLEANUP_REPORT.md) for the current patch. Compare [the 1.5.1 measurements](FINAL_VERIFICATION_REPORT.md) with [the requirements register](MASTER_CHECKLIST.md). Earlier reviews describe the build at the time of testing.

- [1.5.0 enrollment and monitoring](FINAL_RECHECK_REPORT.md)
- [1.4.0 verification](RAVXOR_NYXARA_FINAL_PASS_REPORT.md), [presentation](PRESENTATION_UPDATE_NOTES.md) and [follow-up](FINAL_AUDIT_NOTES.md)
- [1.3 feature checks](FEATURE_VERIFICATION.md), [security review](SECURITY_REVIEW.md) and [repository access](RAVXOR_NYXARA_RECHECK_REPORT.md)
- [Claim evidence](CLAIM_VERIFICATION.md), [file inventory](FILE_AUDIT.md), [architecture decisions](adr/) and [third-party notices](third-party.md)

## Defensive signals

[Follow a ClientHello, inspect earlier matches and train a site baseline](defensive-signals.md). The guide covers offline secret checks, host inventories, resolver policy and feed formats. [Presentation and validation notes](CAPABILITY_AND_PRESENTATION_REPORT.md) identify the tested scope.

## Operations and review

[Shift and automation controls](api.md#operations) · [Internal review](AUDIT_READINESS.md) · [Supply chain](SUPPLY_CHAIN.md) · [Measurements and limitations](MATURITY_REVIEW_REPORT.md)

[Service evidence matrix](SERVICE_EXPANSION_AND_VAPT_REPORT.md) · [Internal vulnerability assessment](VAPT_FINDINGS.md)
