# Runbook: hardening checklist

Use before exposing the platform to any production network.

## Host

- [ ] Dedicated host or VM; no other services; OS patched.
- [ ] Full-disk or filesystem encryption enabled.
- [ ] SSH key-only, no password login, restricted source addresses.
- [ ] Firewall: allow only the proxy/TLS port from trusted networks; close 9999 to the public.
- [ ] Time synchronisation (chrony/systemd-timesyncd) for TOTP and audit times.
- [ ] Backups copied off-host, encrypted.

## Service

- [ ] `nyx4r4` runs as the system user; `/var/lib/nyx4r4` is 0750; `secret.key` and cert keys 0600.
- [ ] `/etc/nyx4r4.env` is 0640 root:nyx4r4.
- [ ] systemd hardening active (`NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`, `MemoryMax`).
- [ ] `NYX4R4_HOST=127.0.0.1` with a TLS proxy (or TLS certificates set directly).
- [ ] `NYX4R4_ALLOW_PUBLIC_BIND` unset.
- [ ] `NYX4R4_DEMO_MODE` unset in production.
- [ ] `NYX4R4_RED_CAPABILITY_PACK` set only when an authorised testing programme exists.

## Accounts and keys

- [ ] One-time admin password changed; `initial-admin.txt` deleted.
- [ ] MFA on all admin accounts; recovery codes stored offline.
- [ ] Separate accounts per person; least-privilege roles; at least two approvers exist.
- [ ] Inactive users disabled; leavers removed promptly.
- [ ] API keys named by sender, stored in a secret manager, rotated on schedule; revoked when retired.
- [ ] Agent tokens single-use enrolment; revoked agents cannot send.

## Monitoring

- [ ] `/healthz` monitored every 30 s.
- [ ] `/api/metrics` scraped; alert on `nyx4r4_dropped_total > 0` and growing `nyx4r4_detection_errors_total`.
- [ ] `/api/audit/verify` checked daily; alert on `valid: false`.
- [ ] `/api/capacity` watched; action at 85% disk.
- [ ] Agent offline alert reviewed (Agents view shows health).
- [ ] Flagged AI calls and shadow AI assets reviewed weekly.

## Content and process

- [ ] Baseline rules reviewed against your environment; false-positive notes updated.
- [ ] Suppressions have a reason and an expiry.
- [ ] Playbooks tested in dry run; high-impact steps reviewed.
- [ ] Backup restore drill completed within the last quarter (recorded).
- [ ] Red/purple tests have written authorisation and a case.
- [ ] Incident response runbook and contact list available offline.
