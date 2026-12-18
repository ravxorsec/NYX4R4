# Runbook: restore administrator access

Use when no administrator can sign in (lost password, lost MFA device, lost one-time file). You need shell access on the server.

## Option A — another administrator exists

Users & roles → find the locked-out account → **Reset password**. Give the temporary password out of band. The user signs in, sets a new password, and re-enrols MFA.

## Option B — reset MFA for a user who knows their password

Not available in the console in 0.1.0 (an admin can only reset the password). Use the database carefully:

```bash
sudo systemctl stop nyx4r4
sudo cp /var/lib/nyx4r4/nyx4r4.db /var/lib/nyx4r4/nyx4r4.db.bak-$(date +%s)
sudo -u nyx4r4 sqlite3 /var/lib/nyx4r4/nyx4r4.db \
  "UPDATE users SET mfa_enabled=0, mfa_secret=NULL, recovery_codes_json='[]' WHERE email='admin@nyx4r4.local';"
sudo systemctl start nyx4r4
```

Record this action in your change log. After sign-in, re-enrol MFA immediately.

## Option C — create a new break-glass super admin

```bash
sudo systemctl stop nyx4r4
cd /opt/nyx4r4/app/backend
sudo -u nyx4r4 env $(grep -v '^$' /etc/nyx4r4.env | xargs) PYTHONPATH=. \
  /opt/nyx4r4/venv/bin/python - <<'PY'
import uuid
from nyx4r4.db import get_db
from nyx4r4.security import hash_password, utcnow, new_token
db = get_db()
tenant = db.one("SELECT id, name FROM tenants ORDER BY created_at LIMIT 1")
email = "breakglass@nyx4r4.local"
password = new_token(18)
existing = db.one("SELECT id FROM users WHERE email=?", (email,))
if existing:
    db.execute("UPDATE users SET password_hash=?, status='active', role='super_admin', must_change_password=1, mfa_enabled=0, mfa_secret=NULL, failed_attempts=0, locked_until=NULL, updated_at=? WHERE id=?",
               (hash_password(password), utcnow(), existing["id"]))
else:
    db.execute("INSERT INTO users (id, tenant_id, email, username, password_hash, role, status, recovery_codes_json, must_change_password, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
               (str(uuid.uuid4()), tenant["id"], email, "breakglass", hash_password(password), "super_admin", "active", "[]", 1, utcnow(), utcnow()))
print("Break-glass admin:", email)
print("One-time password:", password)
PY
sudo systemctl start nyx4r4
```

Sign in, change the password, enrol MFA, then disable or delete the break-glass account after normal access is restored.

## Option D — full reset (evaluation only)

No data needs to be kept: stop the service, move `/var/lib/nyx4r4/nyx4r4.db*` aside, start the service, and read the new one-time password from `/var/lib/nyx4r4/initial-admin.txt` (the service recreates the bootstrap admin). This deletes operational history. Never do this in production without an approved backup.

## After recovery

- Confirm `GET /api/audit/verify` returns `valid: true`.
- Review the audit log for actions between the lockout and the recovery.
- Record who performed the recovery and why.
