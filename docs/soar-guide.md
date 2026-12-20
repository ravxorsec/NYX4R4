# SOAR guide

Playbooks look up local records, open cases, generate reports and record response requests. There is no shell action and no arbitrary code execution.

## 1. Playbook format

```yaml
key: pb-example
name: Example response
version: 1
trigger: alert            # alert | case | schedule | manual
description: What it does and does not do.
steps:
  - id: lookup
    action: lookup_asset
    params:
      host: "{{entity.host}}"
  - id: isolate
    action: isolate_host
    approval: required
    params:
      host: "{{entity.host}}"
  - id: case
    action: create_case
    params:
      title: "Containment - {{entity.host}}"
      severity: high
```

Placeholders: `{{alert.id}}`, `{{alert.title}}`, `{{alert.severity}}`, `{{entity.host}}`, `{{entity.user}}`, `{{entity.ip}}`, `{{params.anything}}`. Unknown placeholders resolve to an empty string.

## 2. Action catalog

| Action | Impact | What it does |
|---|---|---|
| `enrich_indicator` | none | Look up an indicator in tenant threat intel |
| `lookup_asset` | none | Return asset posture, tags and agent state |
| `lookup_identity` | none | Return identity record |
| `notify` | none | Record a message in the run without delivery |
| `generate_report` | none | Generate a report artifact |
| `request_approval` | high | Pause for a second authorised user |
| `create_case` | low | Open a case and link the alert |
| `block_indicator` | high | Add a local indicator or return an existing match |
| `collect_artifact` | medium | Record a request without retrieving evidence |
| `isolate_host` | high | Tag the local asset without changing its network access |
| `disable_user` | high | Mark the local identity disabled without changing a directory account |
| `quarantine_file` | high | Record a quarantine request without moving a file |

Impact level `high` always requires approval, whether or not the step sets `approval: required`.

## 3. Execution model

1. A run starts with `dry_run: true` by default. Dry-run validates parameters, renders placeholders, computes the **blast radius**, and records a preview without applying actions.
2. A real run executes steps in order. When a step needs approval, the run status becomes `awaiting_approval`. Prior non-approval steps have already executed (they are low/medium impact).
3. A different authorised user (capability `approve`, not the requester) approves or rejects. On approval, the pending step executes and later steps continue; a later high-impact step pauses again.
4. Every run and step outcome is stored and audited (`soar.run`, `soar.approve`, `soar.reject`).

## 4. Blast-radius preview

For targets, the preview lists known assets, criticality, tags, and warnings:

- Target is tagged `protected`, `domain-controller`, or `hypervisor` → warning that isolation could interrupt critical services.
- Target has critical business criticality → warning.
- Target or identity is unknown → warning.
- Disabling a privileged identity → warning.

Warnings are informational; approval still applies. Review them before approving.

## 5. Idempotency and safety

- `block_indicator` and `isolate_host` are idempotent.
- No action calls a shell or arbitrary HTTP endpoint.
- No rate-limit breaker exists in this engine beyond approval and impact classes; review runs daily.
- A failed step marks the run failed and stops. The error is stored in the step record.
- If a step's target is an unknown host, the action returns a "not found" result instead of guessing.

## 6. Starter playbooks

| Key | Trigger | Steps | Approval |
|---|---|---|---|
| `pb-ai-policy-violation` | alert | create_case → generate_report → notify | none |
| `pb-bruteforce-response` | alert | lookup_identity → block_indicator → disable_user → notify | block_indicator, disable_user |
| `pb-cloud` | alert | create_case → notify | none |
| `pb-credential` | alert | create_case → notify | none |
| `pb-exfiltration` | alert | create_case → notify | none |
| `pb-honeytoken` | alert | lookup_asset → create_case → collect_artifact | collect_artifact |
| `pb-malware-containment` | alert | lookup_asset → isolate_host → collect_artifact → create_case | isolate_host |
| `pb-mcp` | alert | create_case → notify | none |
| `pb-phishing-triage` | alert | enrich_indicator → create_case → notify | none |
| `pb-ransomware` | alert | create_case → notify | none |
| `pb-shadow-ai` | alert | create_case → notify | none |
| `pb-travel` | alert | create_case → notify | none |
| `pb-vuln-prioritization` | schedule | lookup_asset → create_case → notify | none |

Trigger labels describe intended use. They do not schedule a run by themselves. On the 1.4.0 tag set `approval: required` explicitly for a standalone review step in a multi-step playbook. The branch enforces the pause automatically.

## 7. Importing a playbook

Console: SOAR → Import playbook YAML. The server validates structure and the action catalog on import; unknown actions are refused with the action name.

API: `POST /api/playbooks` with `{"yaml": "..."}` (admin).

## 8. Example: containment of a protected domain controller

1. Alert: "Credential dumping tool or LSASS access" on `dc-01` (tags: protected, domain-controller).
2. SOAR → `pb-malware-containment` → select the alert → **Dry run**.
3. Read the `isolate_host` preview: warning that `dc-01` is tagged protected/domain-controller.
4. Decide. If approved, run with **Execute**. The run stops at `awaiting_approval`.
5. A responder approves. `dc-01` is tagged isolated and the run records a collection request. The case is created.
6. Record the decision in the case timeline; verify actual endpoint state separately.
