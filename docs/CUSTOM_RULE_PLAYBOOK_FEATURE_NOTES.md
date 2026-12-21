# Custom detection and playbook authoring on main

Open **Detection studio → New rule** or **SOAR → New playbook**. Both editors offer YAML, suggestions, inline checks, editable sample JSON and optional natural-language drafting on the configured loopback model. See [manual chapters 18 and 19](user-manual.md#18-writing-and-testing-a-detection) and the [API contract](api.md#reviewed-creation-on-main). The 1.5.2 release artifacts predate these changes.

## Review and operation

- Investigators can create test revisions. A valid AI draft goes directly into the tenant test queue. The model cannot publish or execute. Policy blocks, invalid model output and an unavailable runtime leave manual entry available.
- Revisions and samples are stored in the tenant database. Use synthetic examples without secrets. Audit entries link the actor, revision ID and definition digest. AI entries include model and prompt/output digests. The stored YAML is the editable definition after normalization. Raw prompt text is omitted from the audit record.
- Editing requires another test. The original author or an administrator can supersede a pending revision. Admin approval rechecks its digest, status and tests and inserts a new key atomically with the audit record. Publication and execution are separate permissions. The administrative import API remains a separate trusted interface. The older alert generator cannot auto-activate a result with its save flag.
- Rule tests use isolated normalized streams, with an expected match on the final positive event and no matches on the negative or benign streams. They do not ingest telemetry. The time window uses arrival time. Playbook tests render the sample alert and compute typed previews. A negative control checks that the catalog rejects an unknown action. This tests structure and targeting, not external delivery.
- A passing example cannot guarantee that the model captured intent. Verify group fields, count boundaries, window, sample realism and response targets before approval. The editor uses sample inputs and does not query production history or wire playbooks to automatic triggers.

## Verification evidence

In isolated training data, Chromium exercised both editors against FastAPI with the local qwen2.5-coder:3b model. The manual process rule produced an alert and the manual playbook opened a case. The model initially interpreted “more than five” as five, missed the user grouping and sometimes put the country constraint inside the selection. The adapter now handles these explicit constraints and the matcher checks for two distinct known values inside a group.

The corrected model draft used six failed logins per user in 120 seconds with variation in raw.country. After review, ingestion for a different sample username produced the custom alert. The model playbook waited for independent approval. An authenticated responder approved the run. The local asset gained an isolated tag and notification remained a recorded request. No firewall change or message delivery occurred. The audit chain verified 55 entries, including two AI drafts, four manual or edited test revisions and four publication approvals.

[Eight automated scenarios](../tests/test_authoring.py) substitute deterministic model responses at the inference boundary. They exercise manual and AI creation, replay, approval, execution, cross-tenant denial, stale revisions, blocked prompts, disabled AI, malformed YAML, country grouping and legacy generator behavior. Reproduce with `python -m pytest -q tests/test_authoring.py` in the project test environment. A real local model is needed to repeat the browser inference check. Its output can vary.

Semgrep flagged the pre-existing owner-only agent state directory mode 0700. This grants no group or public permissions. Trivy identified the all-zero synthetic key in a local compiled replay cache. A separate scan of exported tracked source reported no findings.
