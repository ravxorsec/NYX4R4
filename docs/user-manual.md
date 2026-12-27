# RAVXOR NYXARA — User manual

## First session

Start with [Training](installation.md#deployment-choices). Change the temporary password, enrol MFA, store recovery codes privately and name the organisation. Check the source timestamp on one event before reviewing its matches. Use a separate tenant for synthetic data.

### How do I…

- **Add an agent?** Generate and [verify a signed script](installation.md#deployment-choices). Confirm a heartbeat.
- **Tune a noisy rule?** Inspect the matching fields. Test a narrower condition against a known match and a benign example. Set an expiry on temporary suppressions.
- **Run an AI hunt?** Ask for a query draft, review its filters and run the search yourself. Use structured filters if the model is offline.
- **Export a report?** Select a report and format in Reports. Check the tenant and contents before sharing.
- **Change appearance?** Choose a theme in the console preferences. Listener and service environment changes require a restart.

This manual is for administrators and analysts. Each chapter gives the purpose, who it is for, what you need, the steps, the expected result, common mistakes, safety notes, and related chapters. The same guidance is available in the console under **Manual**.

Conventions: **Bold** is a console label. `Code` is a value or command. Times are UTC unless stated.

---

## 1. Welcome to RAVXOR NYXARA

**Purpose:** Understand what the platform does and what it does not do.
**Audience:** Everyone.
NYXARA collects events, scores matches and links the evidence to cases and response requests.
**Expected result:** You can trace an alert to its source and review the proposed action.
**Related:** 2, 3, 27, 28.

## 2. Key concepts

**Purpose:** Learn the words the console uses.
**Audience:** Everyone.
- **Event:** one raw record (process start, login failure, file change, AI call) plus its normalised view.
- **Detection rule:** YAML logic that matches events. Status draft/test/review/published/deprecated.
- **Alert:** a fused match with an explainable risk score, deduplicated by rule and entity.
- **Case:** the investigation container with tasks, evidence, timeline, comments.
- **Playbook:** a SOAR workflow of typed actions.
- **Run:** one execution of a playbook (dry-run or real).
- **AI-BOM:** the inventory of models, agents, and tools.
- **MCP:** Model Context Protocol; a standard way for AI agents to call tools. NYXARA keeps an allowlist of servers.
- **Coverage:** a map of techniques referenced by published rules.
**Common mistakes:** Calling a rule an alert, or assuming a dry run changes something.
**Related:** 14, 18, 19.

## 3. System requirements

**Purpose:** Know what hardware and software you need.
**Audience:** Administrators.
Minimal: 4 CPU, 8 GB RAM, 50 GB disk, Linux with systemd, Python 3.11+. Standard: 8 CPU, 16 GB, 200 GB. Performance: 16+ CPU, 32+ GB. Browser: a current Chromium or Firefox.
**Expected result:** The installer selects a profile and warns if resources are below it.
**Common mistakes:** Using a Python older than 3.11; ignoring free-disk warnings.
**Related:** 4, 5, 6.

## 4. Linux installation

**Purpose:** Install on a Linux server with one command.
**Audience:** Administrators with sudo.
**Prerequisites:** The repository and port 9999 free.
1. `git clone https://github.com/ravxorsec/NYX4R4.git && cd NYX4R4`
2. Run `sudo ./install.sh --training` for a loopback lab. [Deployment](installation.md#deployment-choices) defaults to LAN access with TLS.
3. Read the change summary. The installer creates the `nyx4r4` user, `/opt/nyx4r4`, `/var/lib/nyx4r4`, a virtual environment, a certificate, `/etc/nyx4r4.env`, the database, and a systemd service.
4. Wait for the health check.
**Expected result:** The console URL and the one-time password appear. `systemctl status nyx4r4` is active.
**Common mistakes:** Running without sudo; using an occupied port; browsing `http://` while TLS is on.
**Safety:** Use `--lan` for remote agents over TLS. On an untrusted LAN, enable the IP allowlist in Settings → Network, use TLS, and choose `--loopback` if you do not need agents on other hosts.
**Related:** 6, 7, 30.

## 5. Windows installation

**Purpose:** Run NYXARA from a Windows workstation for evaluation.
**Audience:** Administrators evaluating the platform.
**Prerequisites:** WSL2 with an Ubuntu distribution, or Docker Desktop.
1. In WSL2, follow Chapter 4. The console is reachable at `https://localhost:9999`.
2. With Docker Desktop: `docker compose up -d --build`, then read the one-time password in the logs or the volume file.
**Expected result:** The sign-in screen loads.
**Common mistakes:** Expecting full Windows telemetry. The agent is Linux-first; it has process and host fallbacks for Windows/macOS, but registry and Windows event log collection are not built.
**Related:** 4, 10, 39.

## 6. Air-gapped installation

**Purpose:** Install without internet access.
**Audience:** Administrators in restricted networks.
**Prerequisites:** A connected machine with the same OS, architecture and Python major and minor version and the repository.
1. On the connected machine: `bash deploy/make_offline_bundle.sh`.
2. Record the checksum of `SHA256SUMS`.
3. Copy and extract the bundle. In the extracted directory compare the SHA256SUMS digest to the recorded value and run `sha256sum -c SHA256SUMS`.
4. Run `sudo ./install.sh --offline .` in that directory.
**Expected result:** Same as Chapter 4, with no network access. The running service makes no outbound calls.
**Common mistakes:** Skipping checksum verification; mismatched Python versions.
**Safety:** Verify checksums before installing; a tampered bundle is a supply-chain risk.
**Related:** 4, 33.

## 7. First login and admin setup

**Purpose:** Take control of the first administrator account.
**Audience:** The first administrator.
**Prerequisites:** Chapter 4 finished.
1. Open the console URL. Accept the self-signed certificate warning on localhost only.
2. Sign in as `admin@nyx4r4.local` with the one-time password from `data/initial-admin.txt` (or the installer output).
3. Set a new password (12+ characters, upper, lower, digit).
4. The onboarding wizard opens.
**Expected result:** You are signed in; the one-time password file is deleted; the checklist shows six steps.
**Common mistakes:** Closing the terminal before saving the password; losing the file before first login.
**Safety:** Never reuse the one-time password.
**Related:** 8, 9.

## 8. Password reset and MFA

**Purpose:** Protect the account with a password and TOTP, and recover access.
**Audience:** All users.
1. After changing the temporary password, complete the mandatory MFA prompt before opening the console.
2. Add the secret or provisioning URI to your authenticator.
3. Enter the 6-digit code and confirm.
4. Store the 10 recovery codes offline. They are shown once.
5. To change a password later: user menu → change password. Each recovery code works once.
**Expected result:** Next sign-in asks for email, password, then the code.
**Common mistakes:** Saving recovery codes in the same place as the authenticator; losing them.
**Safety:** Recovery codes bypass TOTP. Treat them like spare keys. Admins can reset a password from Users but cannot see your MFA secret.
**Related:** 7, 30.

## 9. Dashboard tour

Open **Fusion Center** to review escalation thresholds, response times, labeled replay scores and storage. Follow the [operator walkthrough](fusion.md) to configure teams, validate a device log, work through a VPN and plan hot and cold retention.

**Purpose:** Find your way around the console.
**Audience:** Everyone.
- **Command center:** open alerts, events, coverage, agents; event chart; open alerts by severity; mode switch; recent activity.
- **Events / Alerts / Cases:** daily operations.
- **Assets / Identities / Threat intel / Hunting:** understanding and pivoting.
- **Detections / SOAR / AI & MCP / DLP / Agents:** content and integrations.
- **Coverage / Deception / Compliance / Reports:** posture and evidence.
- **Users & roles / Audit log / Settings / Manual:** administration.
Top bar: mode switch, global search (press `/`), user, sign out.
**Expected result:** Every screen states its purpose in one sentence.
**Common mistakes:** Looking for a build step; there is none.
**Related:** 2, 14, 15.

## 10. Connecting the first agent

**Purpose:** Collect real telemetry from a host.
**Audience:** Administrators.
**Prerequisites:** An agent host with Python 3 and network access to the console.
1. Open Agents and generate a fresh installer for the target operating system.
2. Verify the signature using the [installation guide](installation.md).
3. Run on the destination with elevated privileges. Keep the embedded credential private.
4. Check the host in Agents and Fusion Center.
5. Watch Agents and Events in the console.
**Expected result:** Confirm a recent heartbeat in Agents. The collection profile and host permissions determine which events appear.
**Common mistakes:** Reusing a token (single use); a firewall blocking the port; wrong URL scheme; running as a user who cannot read `/var/log/auth.log` (auth events from the log are skipped, host telemetry still works).
**Safety:** The agent has no remote shell. The token is stored 0600 in `~/.nyx4r4-agent`.
**Related:** 11, 13, 31.

## 11. Connecting network devices

**Purpose:** Send syslog, firewall, proxy, or DNS metadata.
**Audience:** Administrators.

Configure the optional [UDP and TCP syslog listener](syslog.md) on a trusted network. For authenticated forwarding, use a forwarder that posts JSON to `/api/ingest` with an API key. Field aliases: `src_ip`, `dst_ip`, `dns`, `action`, `hostname`, `username`, `process`, `path`, `event_type`. Example body: `{"source":"fw","events":[{"event_type":"network_connection","data":{"src_ip":"10.0.0.5","dst_ip":"203.0.113.9","dst_port":443}}]}`.
**Expected result:** Events appear under category network with normalised fields.
**Common mistakes:** Sending an array without the `events` wrapper; using a revoked key.
**Safety:** Do not send full packet payloads; keep to metadata.
**Related:** 13, 18.

## 12. Connecting cloud accounts

**Purpose:** Bring cloud audit and configuration events into NYXARA.
**Audience:** Administrators.
Direct cloud connectors are unavailable. Export events (for example CloudTrail via a small forwarder) and post them as `event_type: "cloud_audit"` with `provider`, `action`, `outcome`, and `account` fields. The rule `nyx-1014` detects public ACL changes.
**Expected result:** Cloud events appear with category `unknown` unless mapped; use `event.category` in data or a short alias mapping.
**Common mistakes:** Sending credentials in event data; use short-lived read-only exports.
**Safety:** Store cloud keys in the forwarder's secret store, never in event payloads.
**Related:** 13, 24.

## 13. Understanding the event stream

**Purpose:** Read events and see raw and normalised views.
**Audience:** Analysts.
Open **Events**. Filter by category or text. Choose **Inspect** to see the normalised ECS-style fields, the raw payload, and any linked alerts. Raw is preserved before normalisation.
**Expected result:** You can confirm what the detector saw.
**Common mistakes:** Searching for a dotted field with the Events filter (use Hunting for field queries).
**Related:** 14, 17.

## 14. Understanding alerts and risk scores

**Purpose:** Prioritise alerts with evidence.
**Audience:** Analysts.

1. Open **Alerts** and filter by **Unassigned**. Select **Claim** on an open alert, then **Assigned to me**. If someone else claimed it first, refresh the queue.
2. Open the title. Compare the entity, rule and linked events with the risk breakdown. Asset criticality, identity privilege, confidence and other signals affect priority. A score is not a probability.
3. Select **Triage** or **Investigating**. Record a meaningful closure note when resolving an alert or marking a false positive.
4. To hand work back, select **Release to queue** on your open alert and enter a short audit note. The alert returns to **Unassigned**. Put investigation context in a linked case for colleagues who lack audit access. Keep credentials out of notes.

Use an approval-gated playbook for containment. Verify the target and request a second reviewer.

**Related:** 15, 16, 18.

## 15. Working an incident

**Purpose:** Run an investigation from alert to closure.
**Audience:** Analysts and responders.
1. Open an alert → **Open case** (or create a case directly).
2. In the case: add tasks, assign, post comments, register evidence hashes with chain of custody, add timeline notes.
3. Use dry-run SOAR to preview response; use Execute when approved.
4. Close the case with a closure reason and lessons learned.
**Expected result:** The case holds alerts, tasks, evidence, timeline, comments, and a signed audit trail.
**Common mistakes:** Closing without a reason (refused); destroying evidence after isolation.
**Safety:** Preserve evidence before containment where possible.
**Related:** 14, 19, 20.

## 16. Asset and identity explorer

**Purpose:** Add context to hosts and users.
**Audience:** Analysts.
**Assets:** hostname, IP, OS, site, criticality, tags, agent state, open alerts. Open a host to change criticality/tags and see its relationship graph. Tags `internet`, `dmz` raise exposure; `protected` triggers blast-radius warnings.
**Identities:** username, department, privilege, status, open alerts. Set privilege (`privileged`, `service`) to raise risk for that identity.
**Expected result:** Risk scores adapt to the context you set.
**Common mistakes:** Tagging everything critical, which flattens ranking.
**Related:** 14, 19.

## 17. Threat intelligence

**Purpose:** Enrich events with local indicators.
**Audience:** Analysts.
**Threat intel → Add indicator**: type (ip, domain, url, sha256, md5, email, filename), value, confidence, source, optional expiry. An event matching a live indicator gets a threat-intel factor in its risk score (×1.20). Expired indicators stop matching.
**Expected result:** The alert breakdown shows `threat-intel match yes`.
**Common mistakes:** Adding indicators without expiry; importing untrusted lists without review.
**Safety:** Review before blocking. A false indicator can block good traffic.
**Related:** 14, 19.

## 18. Writing and testing a detection

**Purpose:** Create a rule, test it, and publish it safely.
**Audience:** Analysts and administrators using the main branch. The tagged 1.5.2 installers predate this workflow.

1. Open **Detection studio → New rule**. Use the field picker to insert a path at the cursor. Paste YAML or describe a rule and choose **Draft with local AI**. Generation replaces the editor. Copy any unsaved work first.
2. For example, ask for “the same user fails login more than 5 times in 2 minutes from different countries”. Check for count 6, timeframe 120, grouping on `user.name` and `vary_by: raw.country`. Your source must supply a country value. The rule does no geolocation.
3. Edit the YAML and the **Test data** JSON. Use synthetic data only. The tenant stores these examples and revisions. Each of `positive` and `negative` accepts a single event or up to 100 events such as `{"event_type":"auth_failure","data":{"username":"sample","country":"CA"}}`. Only the last positive should fire. Replay runs immediately in order, without simulating historical timing.
4. **Test and save revision** checks the real matcher, including a benign login control. AI drafts automatically enter this test queue. Change either input and repeat the test. Check the examples yourself because a model can misunderstand the request and generate matching tests for the wrong behavior.
5. An administrator opens the same editor, selects the revision in **Test queue**, checks the YAML and results, confirms review and chooses **Approve and publish**. Approval reruns the tests. Existing keys cannot be replaced. The queue shows the newest 100 pending revisions.

For both editors, generation needs a configured loopback model. A blocked, unavailable or invalid model response leaves manual entry available. A failed test cannot activate a draft. Use the database status in the console to check activation. The stored YAML preserves the tested text.

**Expected result:** The rule shows `published` and is loaded by the engine immediately.
**Common mistakes:** Wrong field path; forgetting `event.type`; threshold group field not present.
**Safety:** Include false positives and response guidance. Never test against production data you are not allowed to use.
**Related:** 13, 14, `docs/detection-guide.md`.

## 19. Building a SOAR playbook

**Purpose:** Automate response safely.
**Audience:** Responders and admins.
1. Open **SOAR → New playbook**. Paste YAML or try **Draft with local AI** with “Isolate the alert host and notify the SOC channel”. Review the catalog inputs, edit the sample alert, and choose **Test and save revision**. Inspect each target and approval requirement. The negative check rejects an unknown action. An administrator selects the revision, confirms review and chooses **Approve and activate**. Activation makes the playbook available for manual runs. It does not start a run or attach a trigger.
2. Run with an alert in **dry run**. Read the blast radius preview and warnings.
3. Run with **Execute**. High-impact steps pause for approval.
4. A different authorised user approves or rejects.
**Expected result:** Runs and steps are recorded; `soar.run` and `soar.approve` appear in audit.
**Common mistakes:** Expecting `run` to do something in dry run; self-approval (refused).
**Safety:** High-impact actions need a second person. Review warnings for protected assets.
**Related:** 20, `docs/soar-guide.md`.

## 20. Approving high-impact actions

**Purpose:** Apply the two-person rule to destructive or disruptive steps.
**Audience:** Responders, security admins, super admins.
1. Open **SOAR**; a run shows `awaiting_approval`.
2. Choose **View**: check step, target, warnings, preview.
3. **Approve step** or **Reject**. The requester cannot approve.
**Expected result:** Verify the audited decision and each step result. Notification, quarantine and collection only record requests. An isolation tag does not interrupt host traffic.
**Common mistakes:** Approving without reading warnings; sharing accounts (breaks accountability).
**Safety:** If unsure, reject and gather evidence first.
**Related:** 15, 19.

## 21. AI and MCP inventory

**Purpose:** Know which AI assets exist and what they can reach.
**Audience:** AI governance lead, analysts.
**AI & MCP → Add asset**: kind, name, provider, model, owner, data class, status (approved/pending/shadow). **Register server** for MCP: name, endpoint, per-tool permissions (true/false), allowlist flag.
**Expected result:** The AI-BOM and MCP registry list your assets; shadow assets count on the overview.
**Common mistakes:** Registering a server without tool permissions; leaving `"*": true`.
**Safety:** Default-deny sensitive tools (`export_all`, `delete_*`).
**Related:** 22, 23, `docs/ai-security.md`.

## 22. Monitoring AI agents

**Purpose:** See what agents do and stop risky calls.
**Audience:** Analysts, AI governance lead.
Send call records to `/api/ai/calls` with an `X-API-Key`. Each call is checked: guardrail patterns and MCP policy. Verdicts: allow, review, block. Flagged calls are audited. Use the **Guardrail lab** to test text and see the exact reasons and redacted preview.
**Expected result:** Agent calls appear with verdict, risk, reasons; flagged count rises for blocked or suspicious calls.
**Common mistakes:** Assuming `allow` means safe; the guardrail is heuristic.
**Safety:** Do not store secrets in prompts; they are redacted in stored summaries but the sender still holds them.
**Related:** 21, 23.

## 23. Data-loss prevention

**Purpose:** Classify sensitive text and review findings.
**Audience:** Analysts, compliance.
**DLP → Classify text** returns data class (public/internal/confidential/restricted), reasons, and a redacted preview. Findings from AI calls are listed below. **Per-host file-type policies** set which extensions each host reports (for example `.pdf`, `.xlsx`, `.sql`) and the action (`alert`, `block`, `log`). Agents do not read file contents; enforcement on endpoints, browsers, and email content is not built; the page states this.
**Expected result:** Card numbers, IDs, and secrets are classified and redacted.
**Common mistakes:** Treating classification as a legal determination.
**Safety:** Redacted previews remove most numbers; never paste real customer data into tools unnecessarily.
**Related:** 21, 22.

## 24. Cloud and vulnerability posture

**Purpose:** Understand current posture coverage.
**Audience:** Security architects.
Cloud posture is limited to rules over cloud audit events you send (for example `nyx-1014` public bucket). A dedicated CSPM/CWPP view, image vulnerability scanning, and EPSS/KEV prioritisation are not built in this version; the compliance view marks vulnerability evidence as partial. Use the asset inventory and alert queue for what the platform can see.
**Common mistakes:** Expecting automatic cloud discovery.
**Safety:** No active scanning by default.
**Related:** 12, 25.

## 25. Compliance views

**Purpose:** Collect evidence for control frameworks.
**Audience:** Compliance auditor.
**Compliance** shows NIST CSF 2.0, ISO/IEC 27001:2022, NIST SP 800-53 r5, CIS Controls v8, SOC 2, GDPR, HIPAA, and PCI DSS mappings with live evidence and status (`supported` or `partial`).
**Expected result:** Each control shows what in NYXARA supports it, or a truthful partial.
**Common mistakes:** Presenting this view as a certificate; it is an evidence aid only.
**Related:** 29, `docs/architecture.md`.

## 26. Check the data source

Analysts should confirm the latest event time, source and parsed fields before relying on silence. A missing feed needs attention before tuning a rule.

## 27. Map a technique

Open Coverage. Check the mapped rules against the fields you receive. Select techniques and enter the authorised scope to generate a checklist.

## 28. Replay an example

Detection engineers can [validate locally](detection-validation.md). Compare an expected match and a near miss. Record unexpected results before publishing.


## 29. Generating reports

**Purpose:** Produce defensible reports for stakeholders.
**Audience:** Analysts, managers, auditors.
**Reports** → choose report (posture, incident, detection coverage, AI security, compliance, audit trail), format (Markdown, HTML, JSON, CSV) → **Generate**. Choose Download for the complete file. The preview shows at most 16,000 characters. History lets you reopen or download a saved snapshot. If the file is unavailable, check retention and restore the original from backup. Regenerating queries current data.
**Expected result:** A report file in `data/reports/` and a view in the console. Empty sections say so.
**Common mistakes:** Expecting PDF; print HTML to PDF from the browser instead.
**Safety:** Reports contain tenant data; handle as confidential.
**Related:** 15, 25.

## 30. Users, roles, and permissions

**Purpose:** Manage accounts with least privilege.
**Audience:** Super admin, security admin.
**Users & roles → Add user**: email, username, role. The temporary password is shown once; the user must change it at first login. Change roles from the dropdown; disable leavers (sessions revoked immediately); reset passwords when needed.
**Expected result:** Users can do exactly what their role allows; denied actions return a clear message.
**Common mistakes:** Too many super admins; shared accounts.
**Safety:** Keep one break-glass super admin with MFA and recovery codes offline.
**Related:** 8, `docs/administration.md`.

## 31. Notifications

**Purpose:** Know how alerts reach people.
**Audience:** Administrators.
Alerts create an in-app notification record (readable through `/api/notifications`), show a toast, and play a short browser tone for critical/high alerts (toggle with the bell in the top bar). The alert queue and open-alert badge are the operational channel. Email, chat, and webhook delivery need outbound connectors, which are not built; the Settings page says they are not configured.
**Common mistakes:** Expecting email notifications.
**Related:** 9, 14.

## 32. Backup and restore

**Purpose:** Protect data and prove recovery.
**Audience:** Administrators.
Follow `docs/runbooks/backup-restore.md`: stop the service (or use SQLite online backup), copy `nyx4r4.db`, `secret.key`, and `evidence/` to encrypted storage, record the checksum, and test a restore into a temporary directory quarterly. Documented RPO target: last backup interval (daily recommended). RTO target: under one hour for a minimal-profile host.
**Expected result:** A restore into a clean data directory shows the same alerts, cases, and verified audit chain.
**Common mistakes:** Backing up the database without `secret.key`; not testing restore.
**Safety:** Backups contain sensitive data. Encrypt and restrict access.
**Related:** 33, `docs/runbooks/backup-restore.md`.

## 33. Updates and rollback

**Purpose:** Apply updates safely.
**Audience:** Administrators.
Updates are optional and SHA256 checked. Run `sudo ./install.sh --update` or `python3 tools/update.py`, copy the SHA256 from the GitHub release page, and paste it when asked. The tool downloads the release and applies files only when the hash matches your input and the release `SHA256SUMS`. Steps in `docs/runbooks/upgrade.md`: read release notes, back up, verify the hash, run the tool, restart, run `/api/health` and `nyx4r4 verify`, test an alert and a dry-run playbook. Roll back by restoring `/opt/nyx4r4/app` from the previous copy and the database backup.
**Common mistakes:** Updating without a backup; skipping the SHA256 check; skipping the health check.
**Safety:** The scheduler checks GitHub at most once a week. Never apply an update when the hash does not match.
**Related:** 32, 34.

## 34. Troubleshooting

**Purpose:** Fix common problems quickly.
**Audience:** Administrators and analysts.
Read `docs/troubleshooting.md` for symptoms: console down, sign-in, CSRF, ingest 401/429, no alerts, agent offline, buffer growth, disk, approval stuck, broken audit chain, Docker permission.
**Expected result:** You identify cause and fix.
**Related:** 32, 38.

## 35. Security best practices

**Purpose:** Operate the platform safely.
**Audience:** Everyone.
1. TLS everywhere; loopback or private network only. 2. MFA on every admin account. 3. Least-privilege roles. 4. Review flagged AI calls and shadow AI weekly. 5. Verify the audit chain daily. 6. Rotate API keys and revoke retired agents. 7. Test backups. 8. Apply updates only after the SHA256 check matches. 9. Never approve a high-impact action without reading the blast-radius preview. 10. Keep a written, signed authorisation for any offensive test.
**Related:** `SECURITY.md`, `docs/threat-model.md`.

## 36. FAQ

**Is there a paid tier required to run NYXARA?** No. The core has no paid dependency.
**Does NYXARA send data to Ravxor?** Core logs stay local by default. Online installations check GitHub weekly for releases. Set `NYX4R4_CHECK_UPDATES=0` and restart the service to disable scheduled checks.
**Can I use it without the agent?** Yes. Send events to the API.
**Does it score alerts with AI?** No. Scoring is deterministic and explainable.
**Can I run it on Windows?** Server: WSL2 or Docker. Agent: Linux-first.
**Why is my rule not firing?** Check published status, field names, threshold, and suppressions (Chapter 34).
**Where are reports stored?** `data/reports/`.
**How do I get the one-time password again?** You cannot; it is deleted after first change. Use another admin or the restore-access runbook.

## 37. Glossary

- **Tenant** groups one organisation’s records and permissions.
- **TOTP** is a short-lived code from an authenticator.
- **Suppression** limits repeat alerts within a defined scope.
- **Dry run** previews a playbook before applying changes.
- **EPS** measures incoming events per second.
- **MCP** connects clients to scoped tools.

## 38. Getting help and reporting vulnerabilities

**Purpose:** Reach support and report security issues safely.
**Audience:** Everyone.
- Bugs and questions: open an issue with version (`GET /api/health`), OS, steps, and error text. Remove secrets and personal data.
- Security issues: private report to the contact in `SECURITY.md`. Do not open a public issue.
- Read `docs/VERIFICATION.md`, `docs/troubleshooting.md`, and the runbooks before filing.
**Expected result:** You know where to look and what to include.


---

## 39. Workflow reference

**Behavior analytics (UEBA-lite).** The Behavior view shows six deterministic checks:
new source IP for a user with history, off-hours login (00:00–04:59 UTC), sign-in to a
dormant identity, one user on four or more hosts in 15 minutes, first-seen process on a
host with 30+ events of history, and 200+ events from one host in five minutes. Each
finding enters the normal alert queue, risk calculation, and suppression path. Turn the
checks off per tenant in Behavior or Settings. Existing tests explain the exact thresholds.

### Investigate a cross-source alert

Open Alerts and search for **Multiple sources alerted on one asset**. Compare the listed event IDs in Events with the source clocks. The check uses the latest 100 arrivals for the asset in 15 minutes and up to 100 open medium-or-higher rule links. Confirm that the three source labels, event types and rule keys reflect separate observations. Reimporting a shared feed can make evidence appear independent.

In SOAR search for the matching rule ID in the [scenario index](MASSIVE_EXPANSION_REPORT.md#scenario-index), then search the library by playbook name. Preview the two task titles and report type. Execute only for the intended alert. Open the case to assign the tasks. A report covers the tenant and may contain unrelated incidents.

### Read the AI Actions feed

Open **AI automation → AI Actions**. Filter by case creation, declined evaluation or review. Read the UTC timestamp and distinguish suggestions from completed case openings. For a separate **AI misbehavior** alert, inspect recent decisions and the contributing alert. Disable automation in its policy if unexpected actions continue. A monitoring alert cannot initiate another automatic case. See [oversight thresholds](MASSIVE_EXPANSION_REPORT.md#oversight).

**Artifact import (automatic).** The console accepts [31 parser profiles](tool-integrations.md), including saved scanner reports. It does not run the tools.
Use **Auto** for a recognized export or pick the parser explicitly. Check the format and event count. The console accepts up to 2,000,000 bytes of UTF-8 text. A busy queue or exhausted tenant API budget can delay imports. Read the [retry and archive guide](tool-integrations.md#choose-an-import-method). On single-tenant servers you can also copy an export file into
`/var/lib/nyx4r4/import` (the **drop folder**). The scheduler imports it on the next
maintenance pass and moves it to `done/` (with a result file) or `failed/` (with the error).
Examples of artifact detections include exposed remote-access ports (`nyx-1019`), high-severity IDS
signatures (`nyx-1020`), risky APIs in a binary export (`nyx-1021`), exploitation framework
activity (`nyx-1022`), malicious or suspicious sandbox verdicts (`nyx-1023`), ClamAV/YARA
malware matches (`nyx-1024`), critical OpenVAS findings (`nyx-1025`), and high-level
host IDS alerts (`nyx-1026`).

**AI agent access (MCP).** AI & MCP includes an MCP panel. It shows the `POST /mcp`
endpoint, the 8 tools, and the recent MCP call trail. Create a read-only or read+write
token there. Read [mcp.md](mcp.md) for client configuration and the stdio bridge.

**Optional local AI.** In AI & MCP, set a local model name (for example
`qwen2.5:3b-instruct`), save it, and test the connection. If Ollama is not installed, run
`deploy/setup-ai.sh`. Then use **Explain with AI** in an alert, or **Ask NYXARA**. Without
a model, a deterministic summary still appears. Answers are suggestions; they cannot run
actions, and every call is audit-logged. Local CPU models can take 30–120 seconds.

**Live updates.** The console opens an event stream. The rail shows a live status with
open alerts and event count, and a new alert raises a toast. If the stream drops, the
console falls back to normal refresh.

**Operations.** Settings now has one-click backups (zip with database copy, secret,
reports, and SHA-256 manifest), active session list with revoke, CSV export buttons for
alerts, events, cases, and audit, **Run maintenance now**, and the behavior toggle.
Threat intel supports JSON and CSV bulk import.

**Installer and automation.** One installer for apt, dnf/yum, pacman, zypper, and
apk; service setup for systemd, OpenRC, runit, and SysV; daily backups at 02:30 with
pruning; `tools/doctor.py` self-check; CLI commands `backup`, `mcp-token`, and
`import-artifact`; optional `--mcp` token at install time.

**Fixes.** A tampered audit `detail_json` now reports a broken chain instead of a server
error. Alert explanations start with the rule or behavior description. Unexpected server
errors are logged with tracebacks. `HEAD /` and `HEAD /healthz` work for monitors.
API key scopes are now enforced: an MCP-only key cannot call ingest routes.

**Signed enrollment.** Sign in with agent management permission and open Agents.
Choose the platform and verify the server URL. The generated script includes a single-use token.
[Check the signature](installation.md#deployment-choices) before running it. Tokens bind to one host; static mode pins the host IP and
dynamic mode accepts an IP change. Enrollment runs an automatic host posture check and
saves a `host_onboarding` report. Settings → Network manages the IP allowlist
and the agent server URL. The top bar has **Displays** (open any view or preset wall in a
separate window in presentation mode) and a bell for alert sound; a telemetry strip shows
disk, memory, data size, hot/cold backups, AI status, and honeypot hits. In Alerts, **Take Action** supports case creation and assignment. Request containment through SOAR. **Network monitor** analyzes submitted flows. On single-tenant nodes the [honeypot](defense.md) can serve a synthetic business scenario. Shared nodes support [scoped canaries](deception.md). **AI & MCP** has an AI hunt button; **SOAR** can draft a playbook with AI;
blocked AI output raises an alert. Threat-intel providers (URLhaus, OTX, AbuseIPDB, MISP,
custom CSV) are configured under **Threat intelligence** and are off by default in
air-gap mode. Six new roles join RBAC; reports add executive, SOC shift, host onboarding,
and network kinds; compliance adds NIST 800-171, CMMC 2.0, ISO 27017, ATT&CK coverage, and
regional cybersecurity requirements. Limits: no raw packet capture, no native signed
Windows `.exe` (PowerShell + Python), limited endpoint file inspection, and external TI sync needs
outbound HTTPS.

### Workspace and validation shortcuts

After sign-in open **Workspace preferences** in the header or **Choose deployment** during setup. Select the lab or direct implementation guide and save. This changes the checklist only. Administrators still control networking and access. Choose a theme and accent in the same dialog. High contrast fixes the focus color. Press Ctrl+K or Command+K, type part of a view name and press Enter to open the first result.

In **Detection studio**, expand **Source visibility**. Check the most recent arrival time before investigating a sudden drop in alerts. Compare absent categories with the labels your devices actually emit. A busy sender may displace quiet senders from the sample. A missing sender requires a separate heartbeat check. See the [replay guide](detection-guide.md) before interpreting the adjacent synthetic scores.

### Fusion Center signal review on main

Select a TLS fingerprint for the hosts and addresses behind its count. Expand **Correlation and score evidence** for the alert explanation and linked case. Check the advisory import date and coverage before treating zero CVEs as meaningful. In **Baseline training and software inventory**, verify the site and device type before replacing a model. See [the defensive signals guide](defensive-signals.md) for worked examples, decoy placements, offline DLP checks, DNS policy and inventory export.

### Shift controls on main

Click Advanced to switch to Basic. Switch back for Fusion Center, administration and authoring. Basic simplifies navigation without changing permissions. In Fusion Center, open Daily trend to compare detection and resolution times. Use Shift handover to leave a short next step without sensitive details. Close a case with a reason, reopen its detail and expand Closure report. Review the contents before sharing.

If automatic changes spike, a super admin can click Pause automation in the header. In Safety, review recent blocks for the whole tenant. Compare the time, rule and target before Undo. Verify the result in local indicators. Correct the noisy input, then reset only the affected rate window. See [operations](api.md#operations).

Under Manual, Optional feedback starts disabled. Enabling it counts page opens and failed page renders in memory only. Preview these two numbers before deciding whether to share them in a public issue. Disable the option, reload or sign out to discard them. There is no automatic submission.
