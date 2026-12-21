# Detection guide

Rules are YAML files in `detections/` and per-tenant copies in the database. This guide describes the supported subset, how to test, and how to tune.

## 1. Rule structure

```yaml
key: nyx-1100                  # unique per tenant, lowercase
name: Clear description
level: medium                  # informational | low | medium | high | critical
confidence: 0.7                # 0..1 multiplies the risk score
status: draft                  # draft | test | review | published | deprecated
description: Why this matters and what evidence it uses.
logsource:
  category: process
  product: linux
detection:
  selection:
    event.type: process_start
    process.name:
      - bash
      - sh
  condition: selection
threshold:                     # optional
  count: 5
  timeframe: 300               # seconds or "5m"
  group_by: [user.name]
attack: [T1059.004]
falsepositives: [What looks the same but is benign]
response: First checks and containment guidance
owner: detection-team
```

## 2. Normalised fields

The pipeline builds an ECS-style view. Selection fields address that view; the raw payload stays in `raw` and is shown under every alert.

| Alias in events | Normalised field |
|---|---|
| hostname, host, computer | `host.name` |
| username, user, account | `user.name` |
| process, image, exe | `process.name` |
| command, cmdline | `process.command_line` |
| parent | `process.parent.name` |
| path, file | `file.path` |
| src_ip, source_ip | `source.ip` |
| dst_ip, dest_ip | `destination.ip` |
| dns, query | `dns.question.name` |
| action, category, url, provider | `event.action`, `event.category`, `url.full`, `cloud.provider` |
| event_type (top level) | `event.type` |

## 3. Matchers

- Scalar: exact match; strings compare case-insensitively; numbers compare numerically.
- List: OR over values.
- Map matchers:
  - `contains: [a, b]` any value is a substring
  - `contains|all: [a, b]` all values are substrings
  - `startswith`, `endswith`
  - `re: "regex"` (Python regular expression)
  - `gt`, `gte`, `lt`, `lte` numeric comparisons
  - `exists: true|false`
- `keywords` in a selection: a list of substrings checked against the whole event JSON.

## 4. Conditions

Grammar: `and`, `or`, `not`, parentheses, selection names, `1 of pattern*`, `all of pattern*`, `1 of them`, `all of them`. Examples:

```yaml
condition: selection_shell and (selection_download or selection_fetch)
condition: selection_type and not selection_allowlist
condition: 1 of selection_*
```

The condition is validated at import. An invalid condition fails the rule with a message; it never runs half-parsed.

## 5. Thresholds

Threshold rules fire when N matches arrive inside the timeframe for the same group. The alert count shows how many matches accumulated. Repeated matches after that update the same open alert (dedup) and increase its count, up to the repeat factor cap.

```yaml
threshold:
  count: 10
  timeframe: 60
  group_by: [source.ip]
```

State is in memory per tenant. A restart clears window state; events already stored are not re-evaluated in 0.1.0.

## 6. Sequences

Ordered rules fire when step 1 matches, then step 2 matches inside `within` for the same `group_by` value.

```yaml
detection:
  condition: step_failed and step_success
  step_failed: {event.type: auth_failure}
  step_success: {event.type: auth_success}
sequence:
  - selection: {event.type: auth_failure}
  - selection: {event.type: auth_success}
within: 300
group_by: [user.name]
```

Limits: one cursor per group; step order must be strict; a gap resets the cursor. Only enabled for rules with a `sequence` block.

## 7. Lifecycle

1. **Draft** — created in Detection studio or imported. Not evaluated.
2. **Test** — run an event JSON against the rule; the response shows each selection result.
3. **Review** — a second person checks logic, false positives, and mapping.
4. **Publish** — requires one positive event that matches and one negative event that does not. Both are executed; failure refuses publish.
5. **Monitor** — watch alert volume and false-positive feedback.
6. **Deprecate** — removes the rule from evaluation; the record stays for history.

## 8. Risk score interaction

Alert severity is the higher of the rule level and the score band, so a high rule never appears as low. The score is:

`base(level) × confidence × asset criticality × identity privilege × exposure × threat-intel × corroboration × repeat × recency`, clamped to 0–100. Every factor is stored on the alert.

To raise attention for important hosts, set asset criticality and tags (`internet`, `dmz`, `protected`), and classify identities (`privileged`, `service`).

## 9. Noise control

- Dedup groups by `rule_key|entity`.
- Suppressions: rule key plus optional entity match, a reason, and an expiry. Expired suppressions stop applying.
- Thresholds turn bursts into one signal with a count.
- Baseline rules include false-positive guidance; read it before tuning.

## 10. Testing content

```bash
cd backend && ../.venv/bin/python -m nyx4r4 verify     # checks every rule in detections/
.venv/bin/python tools/validate_content.py             # rules + playbooks + docs links
.venv/bin/python -m pytest tests -q                    # platform tests
```

For new rules use **Detection studio → New rule** and follow [the manual](user-manual.md). Test the YAML and samples before approval. Existing rules retain their separate edit and publish controls.

For a threshold, `vary_by: raw.country` requires at least two different known countries among the last count qualifying events inside the window for the group. Values are compared case-insensitively. Empty and missing values do not count. A successful variation match clears that group. Time windows use arrival time.


## Artifact rules 1019–1026

- `nyx-1019` Remote-access service exposed on a host — fires on `event.type: asset_service` with `raw.port` in 23, 445, 3389, 5985, 5986, or 5900 (from nmap imports).
- `nyx-1020` IDS reported a high-severity signature — fires on `event.type: ids_alert` with `raw.ids.severity: 1` (Suricata severity 1).
- `nyx-1021` Binary imports injection or download APIs — fires on `event.type: ghidra_indicator` with listed `raw.symbol` values.
- `nyx-1022` Exploitation framework activity in a log — fires on `event.type: exploit_attempt` (Metasploit log import).
- `nyx-1023` Sandbox marked a sample as malicious or suspicious — fires on `event.type: sandbox_report` with `raw.sandbox.verdict` in `malicious`, `suspicious` (Any.run, Cuckoo).
- `nyx-1024` Antivirus or YARA reported malware — fires on `event.type: av_detection` (ClamAV, YARA).
- `nyx-1025` Critical vulnerability found by OpenVAS — fires on `event.type: vuln_finding` with `raw.vuln.cvss` at or above 9.0.
- `nyx-1026` Host intrusion detection raised a high-level alert — fires on `event.type: hids_alert` with `raw.hids.level` at or above 10 (OSSEC, host IDS).

Rules can read raw fields with the `raw.<field>` path and compare numbers with `gt`, `gte`, `lt`, `lte`. See [tool-integrations.md](tool-integrations.md).

## Replay before publication

Open **Detection studio**. Compare the rule key and the four counts with the expected event sequence in [replay.py](../backend/nyx4r4/replay.py) and the [additional event envelopes](../detections/replay.json). A correct scenario fires once on the last positive event. Early matches, near-miss matches and benign matches count as false positives. Recall has a denominator of one per rule. Precision is undefined without any match. The score belongs to a byte-identical YAML revision. An edit removes that evidence. A high score on these tiny synthetic scenarios gives no estimate of field performance.

Run `python -m pytest -q tests/test_quality.py` in the development environment. Change a fixture deliberately in a temporary checkout to confirm that a missing or extra match fails the gate. Before promoting a custom rule, replay locally labeled positives and common benign activity for the same product, version and log source. Review exclusions, retention, clock offsets and sensor coverage with another analyst.

### Review external Sigma

Use a local directory of YAML that you have permission to process. Run from the repository root. Use a new output directory outside the application.

```sh
python tools/sigma_convert.py /path/to/rules > compatibility.jsonl
python tools/sigma_convert.py /path/to/rules --drafts /path/to/new-review-dir > conversion.jsonl
```

Review the final JSON line for totals and earlier lines for rejected files. The converter maps process creation, network connection, DNS query, file and registry events with explicit field lists. It supports literal selections and a limited set of string modifiers. Source scope tests event.type and, when specified, host.os. Verify that sensors emit those exact normalized fields. A path suffix cannot match an image basename alone. Review [the mappings](../tools/sigma_convert.py) before trusting a match. Unknown fields, wildcard values, aliases and condition expansions are rejected. Each .draft records the original digest, status, severity, technique and unverified quality tag. Inspect drafts as text and use the studio to test a new rule. Never place third-party drafts into the automatic seed directory.

The [expansion report](DETECTION_EXPANSION_REPORT.md) separates syntax conversion, license review and accepted rules. For example, forward the complete CloudTrail record as data with event_type set to cloudtrail. Category and product metadata describe the source. Routing depends on the actual selection fields. Preserve structured field types, including booleans.

After an upgrade, compare active YAML with the repository before adopting revised defaults. Startup inserts absent keys and keeps existing definitions. Check the new cloud ACL evidence requirements and review inherited thresholds before enabling any automated response. A modified rule needs new replay evidence. The optional prefer_matches list names lexically earlier keys. If a listed rule already emitted a match for the same event, the broader rule yields to it. An inactive or unmatched rule never suppresses the fallback. The coverage denominator is the local validation catalog.
