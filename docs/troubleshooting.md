# Troubleshooting

Use the symptom. Each entry gives the likely cause, the check, and the fix.

## Console will not load

**Check:** `systemctl status nyx4r4` and `journalctl -u nyx4r4 -n 50`.
**Cause:** service down, wrong port, or TLS mismatch.
**Fix:** `systemctl restart nyx4r4`. Use `https://` when TLS is enabled. Confirm the port in `/etc/nyx4r4.env`.

## Cannot sign in

**Check:** read `data/initial-admin.txt` (one-time password) or the reset flow.
**Causes:** the one-time file was already deleted after a password change; wrong email (`admin@nyx4r4.local` by default); account locked after 5 failures.
**Fix:** wait 15 minutes for lockout, or reset through another admin: Users → Reset password. If no admin can sign in, see runbook `docs/runbooks/restore-access.md`.

## "password change required before continuing"

The first login with the one-time password only allows password change, MFA enrolment, and setup. Change the password, then continue.

## "invalid CSRF token"

The page was open before a re-login, or the session changed. Reload the page (Ctrl+Shift+R). API scripts must send `X-CSRF-Token` from `/api/auth/me` on every POST/PATCH/PUT/DELETE.

## Ingest returns 401

Missing, revoked, or wrong key. Check Settings → API keys (or Agents for agent tokens). Keys are hashed; you cannot read them again. Create a new key and update the sender.

## Ingest returns 429

The queue limit was reached (`NYX4R4_INGEST_QUEUE_LIMIT`) or the per-key rate limit fired. The sender must back off and retry. Check `/api/metrics` for `nyx4r4_dropped_total`. Increase the queue limit only after checking disk and CPU.

## Events arrive, but no alerts

1. Is the rule published? Detections view shows status. Draft rules do not run.
2. Does the event normalise to the fields the rule expects? Use Events → Inspect or Hunting. Compare with the rule's selection.
3. Threshold rule? It needs `count` matches in `timeframe` for the same `group_by`.
4. Suppressed? Check Suppressions with an unexpired entry.
5. Did you change rules? Rules reload on save; check `/api/metrics` `detection_errors_total`.

## Agent shows "never_seen" or "offline"

**Check on the host:** `python3 agent/nyx4r4_agent.py status`, then run with `--once` and read the output.

**Causes:** wrong URL, token revoked, DNS/TLS problem, clock skew, or firewall.
**Fix:** confirm the URL and that `X-API-Key` is the agent token; on self-signed TLS set a trusted certificate or `PYTHONHTTPSVERIFY` is not a fix — install the CA. Revoked agents must enrol again.

## Agent buffer grows

The server is unreachable or rejecting batches. Check `/api/metrics`, disk space, and `journalctl`. The buffer keeps 5000 events and drops the oldest with a message. Fix connectivity; the agent drains on the next cycle.

## High CPU or disk on the server

SQLite writes per event. Check `data/nyx4r4.db` size, `/api/capacity`, and event rate. Reduce ingest, shorten retention, or move to the 0.2 data plane. A full disk stops writes: free space first, then adjust retention.

## Playbook run stays "awaiting_approval"

A high-impact step is waiting. The requester cannot approve. Ask another user with `responder`, `security_admin`, or `super_admin` role to open SOAR → run → Approve. Reject closes the run without executing the pending step.

## Red mode refused

Reasons: capability pack is off (`NYX4R4_RED_CAPABILITY_PACK=1`), role is not `red_operator`/`super_admin`, or no active authorisation. Each denial is in the audit log with the reason.

## Reports show "No records"

The tenant has no data for that section, or retention removed it. For the purple report, publish rules mapped to ATT&CK first.

## Audit verify says BROKEN

The hash chain failed at a record ID. Do not ignore. Take a copy of `nyx4r4.db`, check whether anyone edited the database directly, and treat the platform host as suspect. Restore from a known-good backup if needed.

## Docker: permission denied on the Docker socket

Run with `sudo`, or add your user to the `docker` group and sign in again. Docker Compose could not be tested in the build environment for this reason.

## Reset everything (evaluation only)

Stop the service, move `data/` aside, run `python -m nyx4r4 init`, and start again. Never delete a production `data/` directory without a backup.

## Getting help

Open an issue with version (`GET /api/health`), OS, steps, and the exact error text. Remove secrets and personal data. Security issues follow `SECURITY.md`.
