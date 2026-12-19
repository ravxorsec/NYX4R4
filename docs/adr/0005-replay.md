# ADR 0005 · Validate imported rules before activation

Accepted for the single-node release. Prioritize observable detection behavior over adding unevaluated integrations. Keep the production evaluator as the only matching implementation. Use isolated state to replay small independently labeled cases. Display counts and denominators so analysts cannot confuse a fixture score with fleet performance. Coverage gaps must remain explicit when a rule is customized.

Treat external Sigma as input data. Translate only documented constructs, retain origin metadata and write drafts. Reject ambiguous syntax and unsupported sources. Do not publish automatically. This costs coverage and avoids accidentally broadening a detection through a lossy import.

Keep local deployment and transport paths compatible. Use one integrated implementation phase with a full baseline and a full post-change gate. Treat broader authentication, distributed storage, live vendor integrations and full language support as separate deployment decisions. See the verification register for reasons.

Baseline before changes, revision 6c5eff1. The complete local suite passed 286 tests in 189.22 seconds with one FastAPI TestClient warning. Doctor passed 17 of 17 against a newly initialized database. No external model or tenant data was required.
