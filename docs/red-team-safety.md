# Red and purple team safety

## 1. Legal and ethical notice

Offensive testing is lawful only on systems you own or have **explicit written authorisation** to test. Unauthorised access to computer systems is a crime in most jurisdictions. This document, the mode gates, and the authorisation records are controls, not permission. Read this before using purple or red mode.

## 2. Mode model

| Mode | Purpose | Who can switch | Gate |
|---|---|---|---|
| Blue (default) | Defensive operations | Admin | None |
| Purple | Safe adversary emulation planning and coverage measurement | Admin | Written scope statement in the planner |
| Red | Authorised offensive testing context | Admin | Signed capability pack (`NYX4R4_RED_CAPABILITY_PACK=1`), role `super_admin` or `red_operator`, active written authorisation |

Every mode change is written to the audit log. Denied attempts are audited with the reason.

## 3. What exists in 0.1.0

- **Purple:** a 24-technique catalog with safe, non-destructive activity descriptions, expected telemetry, and detection hooks. Coverage is computed from published rules mapped to ATT&CK techniques.
- **Purple planner:** takes selected techniques and a written scope, returns a reviewed checklist with pre-checks, cleanup guidance, and safety notes. It **does not execute** anything (`executes_anything: false`).
- **Red:** gating and authorisation records only. There is **no offensive execution code** in this repository. No scanner, no exploit, no phishing engine, no credential attack.

If you need to run emulation, run your own approved tooling inside your written scope, with the plan as a checklist, and record outcomes in the case so coverage stays truthful.

## 4. Red mode prerequisites (enforced in code)

1. `NYX4R4_RED_CAPABILITY_PACK=1` on the server (a signed pack delivery is roadmap).
2. User role is `super_admin` or `red_operator`.
3. An active row in `red_authorizations` with `expires_at` in the future. Create it with `POST /api/red/authorizations`: `scope`, `operator`, `reference`, `exclusions`, `expires_at`.

If any condition fails, the switch is refused and audited.

## 5. Authorisation record contents

- Scope: domains, IP ranges, accounts, sites, or assets in scope.
- Exclusions: anything explicitly out of scope.
- Operator: the named person accountable.
- Reference: authorisation document ID or ticket.
- Validity: start and expiry.

Keep the signed document itself in your records; NYX4R4 stores the reference.

## 6. Rules of engagement for a test

1. Get written authorisation before any activity. Confirm the signatory has authority over every target.
2. Define the window, rate limits, and a stop condition (for example production degradation).
3. Use the purple planner with the written scope.
4. Never test third-party or shared infrastructure that is not in scope.
5. Prefer non-destructive validation. Data used in tests must be synthetic.
6. Stop immediately on unexpected impact. Record the time and action.
7. Store results in the case: technique, time, target, evidence, detection outcome (fired or missed).
8. Delete test artifacts. Restore any changed configuration.

## 7. Prohibited by default

Destructive exploitation, denial of service, credential dumping, ransomware or wiper simulation, out-of-scope lateral movement, real data exfiltration, targeting third-party or shared infrastructure, and testing without written authorisation. These stay prohibited in this build.

## 8. Purple coverage honesty

Coverage means "a published rule maps to this technique". It is not proof that the detection fires in your environment. A technique marked covered can still miss due to missing telemetry, a broken agent, or rule logic that does not fit your data. Validate with an approved emulation and record the result.

## 9. Reporting

Reports include technique, expected telemetry, mapped detections, coverage status, and gaps. A coverage report generated from the console is evidence for planning; it is not an audit opinion.

## 10. Checklist before a red-mode session

- [ ] Signed authorisation on file; reference recorded
- [ ] Scope and exclusions written in the authorisation row
- [ ] Capability pack enabled by the server owner
- [ ] Operator has the `red_operator` or `super_admin` role
- [ ] Test window agreed with the service owner
- [ ] Stop condition and contact list agreed
- [ ] Evidence collection and cleanup steps planned
- [ ] Case opened for the test
