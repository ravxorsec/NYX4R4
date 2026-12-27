# AI operations and inventory

Detect records recommendations. Protect can create a case and propose containment for review. Route high-impact changes through a reviewed playbook with a different approver. Treat logs, documents, model responses and canary headers as untrusted evidence.

For built-in honeypot visits and canary callbacks, the AI evaluator stays in Detect mode and skips the model. The [decoy responder](defense.md) owns automatic case creation for these sensor events. Disabling it does not stop alert generation.

| Component | Provenance and version | Risk and control |
|---|---|---|
| Deterministic policy, guardrail and eight built-in MCP tools | NYX4R4 1.5.2 source | Review false positives, scope import separately with mcp:write |
| Optional Ollama-compatible model | Operator-selected runtime, model tag and digest | Record provider, immutable digest, license, data classification and owner before enabling. Reject unverified weights |
| Local event context and user imports | Tenant source and collection time | Poisoning and privacy risk. Minimize fields and restrict access |

No training corpus or third-party model is embedded. For each change replay a fixed synthetic corpus, compare denials, unsupported conclusions and latency with the approved baseline and retain the results. On drift set NYX4R4_AI_DISABLED=1 and restart. Verify model calls and downloads fail and a synthetic detection still succeeds. Re-enable only after review.

Export with `python tools/export_mcp.py > tools.json` in the runtime environment. Sign those exact bytes offline using OpenSSL dgst -sha256 -sign with an EC key. Set NYX4R4_MCP_PUBLIC_KEY and NYX4R4_MCP_SIGNATURE to protected file paths and restart. For a compatible ML-DSA key use pkeyutl -sign -rawin and NYX4R4_MCP_ALGORITHM=ml-dsa. Retest after rotation. Without either path the built-in inventory is unsigned. Require both via site policy.

Review nyx-1038 against the last 128 key observations. Check new tools, over 60 calls per minute and three denials in one minute. Enable NYX4R4_MCP_BUSINESS_HOURS=1 only where 08–18 UTC fits the team. Rotate compromised keys and review their audit trails.

Set `NYX4R4_AI_DISABLED_TASKS=hunt,draft_rule` and restart to withhold these assistant tasks across tenants. Use exact task names from TASKS in ai_runtime.py. This switch does not control model discovery or downloads. Use NYX4R4_AI_DISABLED=1 for the global runtime cutoff. Test the selected tasks and check for the server policy response before connecting sensitive data.

Connected installer profiles default to Protect. Training defaults to Detect. In connected deployments qualifying alerts below 0.80 rule confidence and rules listed under Suggest only record recommendations. A rule confidence value is an author setting, not measured precision. Disabling AI also disables this evaluator. Independent sensor policies must be reviewed separately.
