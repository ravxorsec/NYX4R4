# SOAR guide

Playbooks automate evidence gathering and response through a fixed, typed action catalog. There is no shell action and no arbitrary code execution.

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
| `notify` | none | Record a notification (in-app queue) |
| `generate_report` | none | Generate a report artifact |
| `request_approval` | none | Pause for a second authorised user |
| `create_case` | low | Open a case and link the alert |
| `block_indicator` | medium | Add an indicator to the block list (idempotent) |
| `collect_artifact` | medium | Queue a bounded forensic collection request |
| `isolate_host` | high | Tag the asset `isolated`; agent refuses network collection |
| `disable_user` | high | Mark the identity disabled |
| `quarantine_file` | high | Queue a quarantine request; agent acts only if policy allows |

Impact level `high` always requires approval, whether or not the step sets `approval: required`.

## 3. Execution model

1. A run starts with `dry_run: true` by default. Dry-run validates parameters, renders placeholders, computes the **blast radius**, and changes nothing.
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
- No rate-limit breaker exists in 0.1.0 beyond approval and impact classes; review runs daily.
- A failed step marks the run failed and stops. The error is stored in the step record.
- If a step's target is an unknown host, the action returns a "not found" result instead of guessing.

## 6. Starter playbooks

| Key | Trigger | Steps | Approval |
|---|---|---|---|
| `pb-phishing-triage` | alert | enrich, create case, notify | none |
| `pb-malware-containment` | alert | lookup asset, isolate host, collect artifact, create case | isolate host |
| `pb-bruteforce-response` | alert | lookup identity, block source, disable user, notify | disable user |
| `pb-honeytoken` | alert | lookup host, create case, collect artifact | collect artifact |
| `pb-ai-policy-violation` | alert | create case, AI report, notify | none |
| `pb-vuln-prioritization` | schedule | lookup asset, create case, notify | none |

## 7. Importing a playbook

Console: SOAR → Import playbook YAML. The server validates structure and the action catalog on import; unknown actions are refused with the action name.

API: `POST /api/playbooks` with `{"yaml": "..."}` (admin).

## 8. Example: containment of a protected domain controller

1. Alert: "Credential dumping tool or LSASS access" on `dc-01` (tags: protected, domain-controller).
2. SOAR → `pb-malware-containment` → select the alert → **Dry run**.
3. Read the `isolate_host` preview: warning that `dc-01` is tagged protected/domain-controller.
4. Decide. If approved, run with **Execute**. The run stops at `awaiting_approval`.
5. A responder approves. `dc-01` is tagged isolated and `collect_artifact` is queued. The case is created.
6. Record the decision in the case timeline; harvest evidence before releasing isolation.
