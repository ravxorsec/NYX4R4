# Security policy

## Supported versions

| Version | Status |
|---|---|
| 1.0.x | Current. Security fixes go to the latest 1.0 release. |
| Internal builds before 1.0.0 | Not supported. They were never public releases. |

Maintainer: **Eftekhar Alam Pranto** ([@ravxorsec](https://github.com/ravxorsec)).

## Report a vulnerability

Do **not** open a public issue for a vulnerability. Use the private contact in [security.txt](docs/.well-known/security.txt). GitHub private reporting is enabled for this repository.

https://github.com/ravxorsec/NYX4R4/security/advisories/new

Include: affected version, reproduction steps, impact, and any suggested fix. We aim to acknowledge within 3 business days and to provide a remediation plan within 10 business days. We will credit reporters who ask for it.

Machine-readable contact: https://ravxorsec.github.io/NYX4R4/.well-known/security.txt

Out of scope: findings from testing systems you do not own or lack written permission to test; social engineering; denial of service from unbounded traffic; reports that only show missing features already listed in `docs/VERIFICATION.md`.

## Our security commitments

- No claim of being unhackable, bug-free, or quantum-proof. We document residual risk.
- Offensive capabilities ship disabled. Red mode needs a signed capability pack, the red-team role, and a written authorisation record.
- High-impact actions require approval by a different authorised user. The requester cannot self-approve.
- The platform makes no outbound network call by default.
- No secrets in logs, error messages, or frontend bundles.
- Every release lists test results, known limitations, and checksums (see release gate in `docs/administration.md`).

## Hardening checklist for operators

1. Enable TLS (certificates or reverse proxy). Never expose plain HTTP on a public interface.
2. Keep the console on loopback or a private VPN; do not bind publicly without `NYX4R4_ALLOW_PUBLIC_BIND=1` and TLS.
3. Change the one-time administrator password and enrol MFA at first login.
4. Create least-privilege users; do not share accounts; keep one break-glass super admin.
5. Enable the audit chain verification in your monitoring (`GET /api/audit/verify`).
6. Back up `data/nyx4r4.db`, `data/secret.key`, and `data/evidence/` to encrypted storage.
7. Rotate ingestion API keys; revoke tokens for retired agents.
8. Review the threat model (`docs/threat-model.md`) against your environment.
9. Do not grant the red-team operator role without a written test authority process.
10. Apply updates from verified bundles only; check checksums before installing.

## Residual risk in v1.0.0

- SQLite has no row-level security; tenant isolation is enforced in application code and tested, not by the database.
- Agents authenticate with a bearer token over TLS; mTLS, certificate rotation, and signed configuration bundles are not implemented yet.
- The guardrail is deterministic pattern matching, not a complete injection defence.
- Red mode has gating and authorisation records only; no offensive execution capability exists in the codebase.
- The update channel is manual; signed automatic updates are on the roadmap.
