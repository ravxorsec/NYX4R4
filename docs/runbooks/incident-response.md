# Runbook: incident response with NYXARA

This runbook uses NYXARA itself for a suspected incident. Adapt names to your organisation.

## 0. Prepare

- Roles assigned: analyst, responder, security admin, super admin. At least two people can approve.
- Notification path agreed outside the platform (chat or phone), because outbound connectors are not built.
- Backups tested. API keys and agent tokens stored in a secret manager.
- Contact list and escalation path documented.

## 1. Detect and triage (0–15 minutes)

1. Open **Command center**; review open alerts by severity and risk.
2. Open the top alert; read the explanation and risk breakdown. Note rule, entity, and linked events.
3. Assign yourself: alert drawer → **Triage**.
4. Decide: true positive, false positive, or needs more data. For closure, add a note (required).
5. Open a case for anything that needs more than one step.

## 2. Investigate (15–60 minutes)

1. In the case, add tasks: contain, preserve evidence, eradicate, recover, communicate.
2. Use **Hunting** to pivot: host, user, process, network. Save queries that prove or disprove the hypothesis.
3. Check **Assets** and **Identities** for criticality, exposure tags, privilege, and the entity graph.
4. Preserve evidence early: register SHA-256 hashes and chain-of-custody entries; copy artifacts to encrypted media.
5. Record timeline entries as facts occur; each entry has an actor and time.

## 3. Contain (requires approval for high impact)

1. **SOAR** → choose the playbook (for example `pb-malware-containment`) → select the alert → **Dry run**.
2. Read every step's blast-radius preview, especially the warnings for protected or domain-controller assets.
3. Decide. If approved, run with **Execute**. The run pauses at the high-impact step.
4. A second authorised responder approves or rejects. Isolation adds a local asset tag. A quarantine step records a request only.
5. Verify the tag in **Assets**. Check the endpoint independently before reporting containment.

## 4. Eradicate and recover

1. Remove the cause (patch, credential reset, configuration fix). Record each action.
2. Confirm with queries that the activity stopped.
3. Release isolation only after evidence is preserved and the cause is fixed.
4. Restore services and monitor for recurrence for at least 24 hours.

## 5. Close

1. **Close case** with a closure reason and lessons learned.
2. Generate a report: **Reports → Incident report** (Markdown or HTML).
3. Export evidence hashes and audit extract with the report.
4. Schedule follow-up: new detection rule, suppression review, tuning, or playbook update.

## 6. If the NYXARA host itself is suspected

1. Do not trust console output until verified. Check `GET /api/audit/verify` from a trusted client.
2. Take an offline copy of `nyx4r4.db` and logs before changes.
3. Revoke API keys and sessions (disable users, reset passwords); rotate `secret.key` only if you accept session invalidation.
4. Rebuild or restore from a verified backup (`docs/runbooks/backup-restore.md`), then investigate the access path (SSH, proxy, network).
5. If evidence was tampered with, treat the audit chain as broken and rely on off-host backups.

## 7. Post-incident

- Update `docs/threat-model.md` if a new threat appeared.
- Add or tune detections with tests.
- Update this runbook with what was missing.
- Record time to detect, time to contain, and time to close.
