# RAVXOR NYXARA

NYXARA is a self-hosted SIEM and SOAR console for security teams evaluating their own logs on one Linux server. Start with a source you know, replay a detection, then follow a matching event through risk scoring, case assignment and a response preview.

[![CI](https://github.com/ravxorsec/NYX4R4/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/ravxorsec/NYX4R4/actions/workflows/ci.yml) · [1.5.2 downloads](https://github.com/ravxorsec/NYX4R4/releases/tag/v1.5.2) · [Console tour](https://ravxorsec.github.io/NYX4R4/#tour) · [Feature evidence](docs/CLAIM_VERIFICATION.md) · [Apache-2.0](LICENSE)

![Training tenant with host groups and passive TLS evidence in Fusion Center](docs/assets/fusion.png)

*Training workspace with synthetic events. Check the linked records before acting on a high score.*

## What to check during a shift

Open an alert and choose **Run a playbook** to filter the library by its linked procedure. Preview the steps and review the evidence first. See [service coverage and assessment limits](docs/SERVICE_EXPANSION_AND_VAPT_REPORT.md).

Download the complete report from **Reports** or **History**. The **SOC shift handover** groups arrivals by source and event type. Use it to find timestamps more than an hour from arrival, hosts without recent events, overdue cases and response runs still waiting for approval. It lists expiring indicators and missing framework evidence without including employee identifiers in exposure totals.

[Requirements and evidence](docs/MASTER_CHECKLIST.md) · [Release verification](docs/FINAL_CLEANUP_REPORT.md) · [Operator hub](docs/README.md)

**Library on main** · 265 bundled rules (263 detection families) and 113 playbooks (44 workflow families). See the [tested coverage and input contracts](docs/MASSIVE_EXPANSION_REPORT.md). The tagged 1.5.2 downloads predate this expansion. Review the selected source revision before installing. Existing tenant edits are preserved.

### Follow a signal across a fleet

[Present the running console](https://ravxorsec.github.io/NYX4R4/#tour) or [walk through a synthetic case](https://ravxorsec.github.io/NYX4R4/demo.html). The main branch adds the following workflows to Fusion Center.

- Compare passive JA3 and JA4 observations across hosts. Look back through recent events when new intelligence arrives.
- Train a numeric baseline per tenant, site and device type. Inspect each novelty score and the share of reviewed alerts marked false positive.
- Match submitted software inventories against local CVE, EPSS, KEV and malicious-package records. Export CycloneDX, SPDX or a DLP scan in SARIF.
- Review host-scoped decoy callbacks and Linux startup changes. Export an optional DNS response policy for operator deployment.

Read the [signal contracts and limits](docs/defensive-signals.md) before enabling a policy. These features require the updated main branch. They do not ship in the older 1.5.2 downloads.

## Quick start on Linux

Use a private evaluation host. The minimum profile targets 4 CPU cores, 8 GB of RAM and 50 GB of disk. Check disk use against your own retention period with the [storage calculator](https://ravxorsec.github.io/NYX4R4/#planner).

```bash
git clone --branch main --depth 1 https://github.com/ravxorsec/NYX4R4.git
cd NYX4R4
./install.sh --check --training --loopback --no-ai
sudo ./install.sh --training --loopback --no-ai
```

1. Review the installer before running it as root. The last command binds the console to loopback and disables AI assistance.
2. On the server, open **https://127.0.0.1:9999**. Compare the certificate fingerprint with the installer summary. Sign in as `admin@nyx4r4.local` using the one-time password in the file named there. Change it and enroll a TOTP authenticator.
3. Open **Detection studio** to review the bundled replay results. Then [review the training workflow](docs/README.md) or [configure a syslog sender](docs/syslog.md). Check the event source and timestamp before investigating an alert.

For a network deployment, restrict inbound access first. The Linux installer defaults to TLS on all IPv4 interfaces in Deployment. Training starts on loopback. [Choose modules and verify agent signatures](docs/installation.md#deployment-choices) before deploying.

For a restricted network, use the [offline installation instructions](docs/installation.md). Online installations check GitHub for releases by default. Set `NYX4R4_CHECK_UPDATES=0` to turn off scheduled checks. The [manual evaluation setup](docs/installation.md#3-manual-flow-no-root-evaluation) runs without root. Synthetic demo data requires an explicit seed step.

## From a source to a case

### Collect and inspect

- **Endpoint and API.** Use scoped ingest keys or enroll the Python agent with a single-use token. The agent reports heartbeats, process, authentication, file and network observations where the host permits. It buffers events locally for retries. Generated shell and PowerShell installers support static or changing addresses.
- **Network devices.** Map UDP or TCP syslog senders to tenants on a trusted network. Inspect raw events, normalized fields, asset and identity context, and drop counters. For industrial devices, forward copied sensor records and keep assets in monitor-only scope.
- **Artifact import.** Choose from [31 parser profiles](docs/tool-integrations.md) for captured output, including Zeek, Suricata, host IDS alerts, MISP, YARA and sandbox reports. Check the detected format or select one explicitly. Single-tenant installations can use the scheduled drop folder. Shared servers require a scoped import. Console, API and MCP imports count toward the tenant’s API event limit. The importer never launches the source tools.
- **Business systems.** Forward payment or ERP events to the integration webhook. Inventory records and provider settings alone do not collect transactions.

### Detect and investigate

![Detection studio comparing bundled rules with synthetic replay cases](docs/assets/replay.png)

**Detection studio** includes 265 bundled rules. Test positive and negative examples, thresholds and ordered sequences. Compare the tested rule revision with the active one. A passing replay tells you how the matcher handled the examples. Check source activity separately to learn whether the required events are arriving.

**Behavior** checks for new source addresses, off-hours activity, dormant accounts, multi-host activity, rare processes and event spikes. **Network monitor** analyzes submitted flows for patterns such as regular connections and large transfers. Email and IDS checks use supplied observations. Import indicators from JSON or CSV and review provider matches in context.

The **Alerts** view groups related matches and shows contributing risk factors. Use expiring suppressions for known noise. Claim an alert, pivot to an asset or identity, save a structured hunt and attach evidence to a case. **Fusion Center** brings team routing, escalation and response times together. Leave a handoff note before releasing work back to the queue.

**Cross-source review.** When at least three distinct source labels, event types and rules contribute open alerts for one asset within 15 minutes of arrival, review the linked rule and event IDs. Verify timestamps and source labels before treating the observations as independent.

### Preview and respond

Use the 113 bundled SOAR playbooks to look up context, create cases, record notifications and preview targets. High-impact steps require a second authorized reviewer. Inspect the action result and verify the outcome separately.

- **Investigation tasks.** The 52 paired workflows open a case with a verification task and a follow-up task, then generate a tenant report. Find the rule input and playbook together in the [scenario index](docs/MASSIVE_EXPANSION_REPORT.md#scenario-index).
- **AI Actions.** Filter the decision feed by opened cases, declined evaluations or review. Separate oversight alerts flag unusual case volume, repeated low-confidence openings and unexpected action types. Model text cannot authorize containment.
- **Local controls.** Posture checks, block indicators and isolation tags affect NYXARA policy. The [HTTP honeypot](docs/defense.md) serves synthetic records on single-tenant nodes. Eligible visits can trigger a local block and case under the configured policy. On shared nodes, use scoped canary links or tokens.
- **Sensitive data.** DLP classifies submitted text and supports filename policies. Exposure checks compare authorized identifiers with local records. Public profile reads and Have I Been Pwned lookups require [explicit scope and authorization](docs/osint.md).
- **Detection validation.** Map published rules to ATT&CK, generate a scoped checklist and replay examples on your instance.

### Authoring on main

Open **Detection studio → New rule** or **SOAR → New playbook**. Write YAML or ask a loopback model for an editable draft. Test a rule with matching and nonmatching event streams. Preview a playbook on a sample alert and inspect its typed actions. An administrator must approve the tested revision. High-impact runs still require a separate reviewer. See the [authoring guide](docs/user-manual.md#18-writing-and-testing-a-detection).

### AI and MCP

The console tracks declared AI assets, registered servers and recorded tool calls. Guardrails flag patterns in submitted text. The MCP endpoint exposes eight scoped tools over HTTP with an optional stdio bridge. Read access and artifact import use different scopes.

An optional Ollama-compatible model can assist with alert explanations, case summaries, hunts and rule or playbook drafts. Core detection runs without a model. Detect mode records recommendations. Protect can open a case and propose containment for review. Model text cannot execute a playbook.

The behavior checks use sensor summaries such as process ancestry, API order, binary entropy, sandbox verdicts, payment requests and login timing. The [26 synthetic observations](backend/nyx4r4/behavior.py) test those conditions. They cannot establish AI authorship or estimate detection rates on new malware.

## Architecture and operations

![Tenant-scoped sources feeding the detection, investigation and response workflow](docs/assets/flow.svg)

One FastAPI service runs the console and API against SQLite. The original repository URL, `nyx4r4` service name and `NYX4R4_*` environment variables remain in use.

- Configure tenant access, 13 roles, session revocation, TOTP, trusted certificates and network allowlists. Review audit-chain integrity and export reports for control mapping.
- Watch live alerts, storage usage and source health. Use display preferences, presentation mode and CSV exports for shift handoff.
- Set retention, check scheduled backups, verify archive manifests and practice restoring a copy. Verify the GitHub attestation for `SHA256SUMS` before relying on downloaded release files.

## Deployment limits

This is a **single-node evaluation release**. SQLite, in-memory correlation windows and bounded buffers limit scale and recovery. Test bursts, disk pressure and restart behavior with a representative workload. No high-availability or sustained EPS guarantee is published.

A local block does not reconfigure a firewall. Marking an identity disabled does not change a directory account. The SOAR steps for notification, file quarantine and artifact collection record requests only. Verify delivery or endpoint changes separately. The 1.4.0 release can return misleading success flags for those steps. [Audit notes](docs/FINAL_AUDIT_NOTES.md) explain the correction included in 1.5.2. Use TLS with agent bearer credentials. Rotating client certificates are unavailable. Review [transport options](docs/pqc.md) before enabling a hybrid TLS profile.

Compliance mappings help organize evidence. They provide no certification. Read the [security review](docs/SECURITY_REVIEW.md) and [deployment assessment](docs/production-review.md) before connecting sensitive data.

## Choosing a workflow

Compare [workflows](docs/competitive-analysis.md) with your current SIEM or SOAR. Replay a known match and a near miss, time the investigation and check which response steps actually changed an asset.

## Host monitoring

In Fusion Center, browse from organization to site, device type and host. Filter Alerts by both IPs, host and time, then share the filtered URL with another authorized analyst. Detections uses linked alert evidence for event filters. Set critical hostnames and service names in Settings. Missing heartbeats can mean a collector outage. Confirm connectivity before escalating.

Administrators can select files offered by each standard agent and review host evidence for selected frameworks. [Monitoring setup and limits](docs/README.md) covers local file permissions, alarm thresholds and manual checks.

## Documentation

The [operator hub](docs/README.md) indexes the guides, runbooks and release evidence.

| I want to | Start here |
|---|---|
| Install or upgrade | [Installation](docs/installation.md) · [Upgrade and rollback](docs/runbooks/upgrade.md) |
| Investigate an alert | [Manual](docs/user-manual.md) · [Detection rules](docs/detection-guide.md) · [Response limits](docs/soar-guide.md) |
| Assess a deployment | [Verification checklist](docs/MASTER_CHECKLIST.md) · [Cleanup and checks](docs/FINAL_CLEANUP_REPORT.md) · [Security policy](SECURITY.md) |

## Maintainers

NYXARA by Eftekhar Alam Pranto

[@ravxorsec](https://github.com/ravxorsec) · [@Pranto-Sec](https://github.com/Pranto-Sec) · [GitHub access record](docs/adr/0007-maintainers.md)

[Contribute](CONTRIBUTING.md) · [Code of conduct](CODE_OF_CONDUCT.md) · [Report a security issue privately](SECURITY.md) · [Notices](NOTICE)

## Operating the current branch

Switch from **Advanced** to **Basic** to concentrate on alerts and cases. In Advanced, open Fusion Center for shift notes and daily detection and resolution times. Super admins can pause automatic response across the server. Safety lists recent local blocks in the current tenant and refuses to undo a block if the policy has since changed.

The [operator hub](docs/README.md) links to [recovery instructions](docs/runbooks/backup-restore.md), the [API](docs/api.md) and [measured limits](docs/MATURITY_REVIEW_REPORT.md). SQLite is the running database. PostgreSQL support is limited to staging snapshots for review.

**Security testing has been internal. No independent external security review has occurred.** See the [review package](docs/AUDIT_READINESS.md). Ravxor Sec maintains the project on a best-effort basis. Use the [issue process](CONTRIBUTING.md) for bugs and [private reporting](SECURITY.md) for security concerns. There is no support SLA.
