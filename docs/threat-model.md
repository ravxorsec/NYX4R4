# Threat model

Method: STRIDE for the platform plus agentic-AI threat modelling for AI features. This is a working document. It lists assets, actors, threats, existing controls, and residual risk. It is not a certification.

## 1. Assets

- Event data and raw payloads (may contain personal data).
- Alerts, cases, evidence hashes, and audit chain.
- User accounts, sessions, MFA secrets, recovery codes.
- API keys and agent tokens.
- Rules, playbooks, suppressions, and mode/authorisation records.
- AI-BOM, MCP registry, and AI call trail.
- The server, the database file, the application secret, TLS keys.

## 2. Actors

- Anonymous internet user (if exposed).
- Authenticated read-only, analyst, responder, auditor.
- Security admin, super admin.
- Compromised endpoint running the agent.
- Malicious or compromised AI agent / MCP server.
- Insider abusing legitimate access.
- Supply-chain attacker (dependency, update channel).

## 3. Threat table

| ID | STRIDE | Threat | Control to review | Residual risk |
|---|---|---|---|---|
| T1 | Spoofing | Credential stuffing or password guessing on login | Argon2id, per-IP rate limit, account lockout after 5 failures, MFA | No federated identity yet; users may reuse passwords |
| T2 | Spoofing | Stolen session cookie | httpOnly + SameSite=Strict + Secure under TLS, CSRF token, expiry, revocation on password change | No device binding; XSS would still matter (CSP limits it) |
| T3 | Spoofing | Forged ingest events | API keys and agent tokens hashed in store, per-key rate limit | No event signing check at server; a leaked key allows injection until revoked |
| T4 | Tampering | Edit audit records to hide activity | Append-only table with SHA-256 chain; `/api/audit/verify` detects edits or gap | Someone with DB write access can rewrite the whole chain; ship audit export off-box |
| T5 | Tampering | Malicious rule or playbook | Rules validated on save; publish needs positive + negative tests; playbooks limited to typed catalog; no shell | Admin can still write a bad rule that causes alert noise |
| T6 | Tampering | Tamper with agent on host | Agent token, heartbeat, policy from server; no remote shell to abuse | Local root can stop the agent; no tamper-evident heartbeat signature yet |
| T7 | Repudiation | User denies an action | Every sensitive action writes actor, action, target, outcome, detail to audit | Clock trust depends on host time |
| T8 | Information disclosure | Tenant A reads tenant B data | Tenant scoping in every query and test; explicit super-admin header switch | SQLite lacks row-level security; a code bug could leak; tests cover main paths |
| T9 | Information disclosure | Secrets in logs or UI | No secrets logged; API keys and agent tokens shown once; CSP; redaction helper | Prompt data in AI calls stores a redacted summary and a hash, not raw prompt |
| T10 | Information disclosure | Exposure of console to the internet | Training loopback, deployment firewall policy; public bind requires an explicit env flag; TLS supported; HSTS under TLS | Self-signed cert used in the default install; operators must supply trusted certificates |
| T11 | Denial of service | Flood ingest to fill disk/CPU | Rate limits, queue cap with 429 and drop metric, body size limits at proxy, retention purge | Single node: a large flood can still exhaust disk before retention runs |
| T12 | Elevation of privilege | Analyst performs admin or response actions | Role capabilities checked per route; tests cover analyst and responder limits | Capability model is coarse; no ABAC per site/asset yet |
| T13 | Elevation of privilege | Requester approves their own high-impact action | Approver identity compared with requester; refusal tested | A second colluding admin is possible by design; audit shows both |
| T14 | Elevation of privilege | Unauthorised agent issuance | Session permissions, CSRF, single-use token and audit |
| T15 | AI: prompt injection | External content tells an agent to ignore rules or leak secrets | Deterministic injection patterns, base64 blob check, verdict with reasons, redaction; Audit on flagged calls | Pattern matching misses novel phrasing; no runtime proxy enforcement in 0.1.0 |
| T16 | AI: tool poisoning | New or changed MCP tool hidden behind a known server name | MCP registry with allowlist and per-tool permissions; call check blocks unknown or denied tools; rule for manifest changes | Registry is manual; signature verification of manifests is not implemented |
| T17 | AI: excessive agency | Agent calls export/delete tools | Denied-tool policy blocks the call; detection rule for sensitive tool names | Tools allowed by policy still execute outside NYXARA's visibility unless routed through the gateway (roadmap) |
| T18 | AI: data exfiltration | Secrets or personal data in prompts/outputs | Secret patterns, data classification, redaction in stored summary, DLP view | No browser/endpoint DLP enforcement; user can paste data outside monitored paths |
| T19 | Supply chain | Malicious dependency or forged update | Pinned runtime requirements; manual verified bundle with SHA256SUMS; CI | No signed images or SBOM automation yet; pip installs from the network in online mode |
| T20 | Insider misuse | Admin disables audit or deletes data | Audit records changes; backup runbook; super-admin actions logged | A super admin with database access can tamper; separate audit sink is roadmap |
| T21 | Physical / host | Theft of disk or backup | Secret key and DB modes 0600; backups should be encrypted by the operator | SQLite file is not encrypted at rest; full-disk or filesystem encryption required |
| T22 | Deception | Canary URL found by a legitimate scanner | Canary hit creates an alert with context | Alert may need triage; it is a signal, not proof |
| T23 | Model risk | AI conclusion wrong or hallucinated | No model call is in any critical path; deterministic fallback exists; output passes the guardrail; AI cannot run actions; every call audited | A model can still be wrong; analysts must verify. Rule drafts are validated but may be low quality |
| T24 | Untrusted artifact text | Malicious content inside an imported nmap/Suricata/Ghidra log tries to inject prompts or break parsers | Parsers never execute tools or content; artifact text is stored as event data; AI context labels it untrusted data and the guardrail checks output; size and event limits | A model may still follow injected text; treat AI answers as untrusted |
| T25 | Remote model endpoint | Administrator points `NYX4R4_OLLAMA_URL` at a third party and alert context leaves the host | Localhost endpoint by default; change requires admin action and is documented | No DLP enforcement on outbound AI prompts at the network layer |

## 4. Agentic-AI threat model (expanded)

Data flow: agent receives input (user, external document, tool output) → decides → calls tool or MCP server → produces output. Trust rule: everything except the system policy is untrusted data.

Controls:

1. Separate data from instructions in prompts (documented rule for future agents).
2. Validate structured outputs before use.
3. Least-privilege tool credentials.
4. MCP registry allowlist and per-tool permissions checked on every recorded call.
5. Evidence citations for claims; second reviewer for high-risk conclusions.
6. No self-approval for high-impact actions.
7. Deterministic fallback for critical paths.
8. Record agent, model, tool, server, decision, verdict, risk, reasons; store a hash of the prompt and a redacted summary, not raw secrets.

## 5. Security assumptions

- The operating system and Python runtime are trusted and patched.
- TLS termination is configured by the operator for any non-loopback use.
- The service user cannot read other users' secrets.
- The clock is reasonably accurate (TOTP, session expiry, authorisation expiry).

## 6. Review cadence

Review this model at each minor release and after any incident. Update the residual-risk table in `docs/VERIFICATION.md` and `SECURITY.md`.

## Evaluation boundary for the NYXARA branch

Treat UDP headers as untrusted even on an allowlisted subnet. A forged sender can poison attribution. Prefer a local authenticated relay and alert on dropped events. A full disk can interrupt event writes and audit logging. Monitor capacity outside this host. A database owner can replace a hash chain, so keep independently protected checkpoints. An administrator of the TLS proxy can impersonate clients. Require authenticated forwarding and separate tenant keys. An attacker controlling a build worker can alter artifacts before hashing. Establish independent signing and verification before promoting any build. Never grant a model permission to approve its own proposed actions.

## Operational controls

| Boundary | Failure | Control and residual risk |
|---|---|---|
| Ingest to response | A noisy source triggers widespread changes | Transactional server and policy budgets. Manual responses and previously admitted changes survive a pause. Monitor the audit trail for automation.tripped. |
| Backup to scratch | Untrusted names, disk exhaustion or missing records | Fixed destination, bounded archive checks, read-only SQLite validation. Keep trusted digests separately. A manifest alone cannot establish provenance. |
| Model daemon | A tag moves to different weights | Optional exact digest pins. Compromise of the local daemon remains outside the verification boundary. |
| Shift and incident records | Stored text reaches another analyst | Tenant filters and text-only rendering. Review snapshots before sharing. Retention applies separately to backups. |
| Pager | Local relay receives alert context | Loopback only, alert identifier and severity only, no redirect following. Protect local port ownership. |
| Staging | Exported records reach the wrong database | Verify tenant, inventory and checksums. Use a separate restricted database. An authorized exporter can still disclose a snapshot. |
