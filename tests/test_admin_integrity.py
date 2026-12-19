"""Regression checks on disposable local tenants only."""
import json

import pytest

from conftest import make_user
from nyx4r4 import routes_admin
from nyx4r4.db import get_db
from nyx4r4.security import verify_audit_chain


@pytest.mark.parametrize("days", [0, -1, 3651, 1.5, False, "1.2"])
def test_invalid_retention_cannot_rename_or_suspend(api, days):
    other = api.post("/tenants", {"name": "Example", "slug": "tenantb"}).json()["id"]
    response = api.patch("/tenants/" + other, {"name": "Changed", "status": "suspended",
                                               "settings": {"retention_days": days}})
    assert response.status_code == 422
    assert get_db().one("SELECT name,status FROM tenants WHERE id=?", (other,)) == {
        "name": "Example", "status": "active"}
    assert api.patch("/settings", {"retention_days": days}).status_code == 422


def test_settings_and_user_audits_minimize_values(api):
    analyst = make_user(api, email="first@example.test")
    assert api.patch("/settings", {"notifications": {"label": "private-fixture"}}).status_code == 200
    assert api.patch("/users/" + analyst["id"], {"role": "responder", "unknown": "private-fixture"}).status_code == 200
    rows = get_db().query("SELECT detail_json FROM audit_events WHERE tenant_id=? "
                          "AND action IN ('settings.update','user.update') ORDER BY id", (api.user["tenant_id"],))
    assert [json.loads(r["detail_json"]) for r in rows] == [
        {"settings_keys": ["notifications"]}, {"role": "responder"}]
    assert verify_audit_chain(api.user["tenant_id"])[0]


def test_audit_failure_rolls_back(api, monkeypatch):
    def fail(*args, **kwargs):
        from fastapi import HTTPException
        raise HTTPException(503, "simulated audit outage")

    member = make_user(api, email="second@example.test")
    before = api.get("/settings").json()["settings"]
    monkeypatch.setattr(routes_admin, "audit", fail)
    assert api.patch("/settings", {"retention_days": 45}).status_code == 503
    assert api.get("/settings").json()["settings"] == before
    assert api.patch("/users/" + member["id"], {"role": "responder", "status": "disabled"}).status_code == 503
    assert get_db().one("SELECT status,role FROM users WHERE id=?", (member["id"],)) == {
        "status": "active", "role": "analyst"}


def test_security_admin_cannot_configure_host_path(api):
    assert api.patch("/settings", {"cold_backup_dir": "/example/host-only"}).status_code == 200
    get_db().execute("UPDATE users SET role='security_admin' WHERE id=?", (api.user["id"],))
    assert api.patch("/settings", {"cold_backup_dir": "/another/path"}).status_code == 403
    assert "host-only" not in api.get("/settings").text
    assert "host-only" not in api.get("/telemetry").text
    saved = api.patch("/settings", {"retention_days": 90})
    assert saved.status_code == 200 and "host-only" not in saved.text


def test_switch_does_not_allow_home_suspension(api):
    other = api.post("/tenants", {"name": "Second", "slug": "second"}).json()["id"]
    response = api.raw().patch("/api/tenants/" + api.user["tenant_id"], json={"status": "suspended"},
                               headers={"X-Tenant-Id": other, "X-CSRF-Token": api.csrf})
    assert response.status_code == 422
    assert api.get("/settings").status_code == 200


def test_setup_scope_and_public_privacy(api):
    other = api.post("/tenants", {"name": "Private example", "slug": "private"}).json()["id"]
    db = get_db()
    db.execute("UPDATE tenants SET name=?, settings_json=? WHERE id=?",
               ("Home example", '{"setup_complete":true}', api.user["tenant_id"]))
    assert api.get("/setup/state").json()["organization"] == "Home example"
    switched = api.raw().get("/api/setup/state", headers={"X-Tenant-Id": other}).json()
    assert switched["organization"] == "Private example"
    assert not switched["setup_complete"] and not switched["has_admin"]
    db.execute("UPDATE users SET role='analyst' WHERE id=?", (api.user["id"],))
    assert api.raw().get("/api/setup/state", headers={"X-Tenant-Id": other}).status_code == 403
    api.raw().cookies.clear()
    public = api.get("/setup/state").json()
    assert public["organization"] == "" and not public["setup_complete"]


def test_session_activity_updates_only_current_session(api):
    from nyx4r4.security import iso_in
    db = get_db()
    expires = iso_in(900)
    db.execute("UPDATE sessions SET last_seen='2000-01-01',expires_at=? WHERE revoked=0", (expires,))
    assert api.get("/auth/me").status_code == 200
    row = db.one("SELECT last_seen,expires_at FROM sessions WHERE revoked=0")
    assert row["last_seen"] != "2000-01-01" and row["expires_at"] == expires


@pytest.mark.parametrize("expires", ["not-a-date", "2030-01-01T00:00:00"])
def test_invalid_session_expiry_fails_closed(api, expires):
    db = get_db()
    db.execute("UPDATE sessions SET expires_at=? WHERE revoked=0", (expires,))
    assert api.get("/auth/me").status_code == 401
    assert not db.one("SELECT 1 FROM sessions WHERE revoked=0")


def test_invalid_lock_time_stays_locked(api):
    from nyx4r4.auth import authenticate
    get_db().execute("UPDATE users SET locked_until=? WHERE id=?", ("invalid", api.user["id"]))
    assert authenticate(api.user["email"], api.password) is None
