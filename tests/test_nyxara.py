from types import SimpleNamespace

import pytest


def test_capacity(ctx,monkeypatch):
    from nyx4r4 import app
    client = ctx[0]
    monkeypatch.setattr(app.shutil, "disk_usage", lambda _: SimpleNamespace(free=2**30))
    assert client.get("/readyz").json() == {"ready": True}
    assert "nyx4r4_disk_free_bytes 1073741824" in client.get("/api/metrics").text
    monkeypatch.setattr(app.shutil, "disk_usage", lambda _: SimpleNamespace(free=1))
    assert client.get("/readyz").status_code == 503
    assert client.get("/healthz").status_code == 200


@pytest.mark.parametrize("name", ["travel", "cloud", "exfiltration", "credential", "ransomware", "mcp", "shadow-ai"])
def test_triage_preview(api,name):
    r = api.post("/playbooks/pb-" + name + "/run", {"dry_run": True})
    assert r.status_code == 200, r.text
    result = r.json()
    assert result["dry_run"] and len(result["steps"]) >= 2


def test_default_mfa_blocks_password_only_sessions(ctx, monkeypatch):
    from conftest import login_raw, read_initial_password, NEW_ADMIN_PASSWORD
    from nyx4r4.config import Settings, settings
    from nyx4r4.security import totp_now

    client, directory = ctx
    monkeypatch.delenv("NYX4R4_REQUIRE_MFA", raising=False)
    assert Settings(data_dir=directory).require_mfa is True
    monkeypatch.setattr(settings, "require_mfa", True)
    pw = read_initial_password(directory)
    headers = {"X-CSRF-Token": login_raw(client, pw)["csrf"]}
    assert client.post("/api/auth/mfa/enroll", headers=headers).status_code == 403
    assert client.post("/api/auth/password", headers=headers, json={
        "current_password": pw, "new_password": NEW_ADMIN_PASSWORD}).status_code == 200
    me = client.get("/api/auth/me").json()
    assert me["user"]["require_mfa"]
    headers["X-CSRF-Token"] = me["csrf"]
    assert client.get("/api/events").status_code == 403
    assert client.post("/api/agents/enroll-token", headers=headers, json={}).status_code == 403
    secret = client.post("/api/auth/mfa/enroll", headers=headers).json()["secret"]
    code = {"code": totp_now(secret)}
    assert client.post("/api/auth/mfa/confirm", json=code, headers=headers).status_code == 200
    assert client.get("/api/events").status_code == 200
    assert client.post("/api/auth/mfa/disable", json=code, headers=headers).status_code == 403


def test_password_change_cancels_pending_enrollment(admin):
    from nyx4r4.security import totp_now
    client, headers = admin["client"], admin["headers"]
    secret = client.post("/api/auth/mfa/enroll", headers=headers).json()["secret"]
    response = client.post("/api/auth/password", headers=headers, json={
        "current_password": admin["password"], "new_password": "Test-only-Fixture-83!"})
    assert response.status_code == 200
    assert client.post("/api/auth/mfa/confirm", headers=headers,
                       json={"code": totp_now(secret)}).status_code == 400
