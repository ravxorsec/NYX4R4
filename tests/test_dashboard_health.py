"""Regression checks for the command center and fleet inventory."""
from conftest import login_user, make_user
from nyx4r4 import routes_v1
from nyx4r4.db import get_db
from nyx4r4.pipeline import stats
from nyx4r4.security import iso_in


def test_fleet_health(api):
    token = api.post("/agents/enroll-token", {}).json()["token"]
    enrolled = api.raw().post("/api/agents/enroll", json={"token": token, "hostname": "lab"}).json()
    for seen, status, health in [
        (iso_in(-30), "online", "online"),
        (iso_in(-901), "online", "offline"),
        (None, "online", "never_seen"),
        ("bad", "online", "unknown"),
        (iso_in(3600), "online", "unknown"),
        (iso_in(-5), "revoked", "revoked"),
    ]:
        get_db().execute("UPDATE agents SET last_seen=?, status=? WHERE id=?",
                         (seen, status, enrolled["agent_id"]))
        assert api.get("/agents").json()["agents"][0]["health"] == health
        assert api.get("/assets").json()["assets"][0]["agent"]["health"] == health
        counts = api.get("/overview").json()["stats"]
        assert counts["agents"] == 1
        assert counts["agents_online"] == int(health == "online")
        assert stats("unrelated")["agents_online"] == 0


def test_telemetry_visibility(api, monkeypatch):
    runtime = {"reachable": True, "configured_model": "local", "models": [], "endpoint": "private"}
    monkeypatch.setattr(routes_v1.ai_runtime, "status", lambda: runtime)
    data = api.get("/telemetry").json()
    assert data["storage"]["data_dir"] and data["backups"]["hot"]["location"]
    assert data["ai"]["endpoint"] == "private"
    assert not data["ai"]["model_installed"]
    runtime["models"] = [{"name": "local:latest"}]
    analyst = make_user(api, email="reader@example.test")
    login_user(api.raw(), analyst["email"], analyst["temp"])
    data = api.get("/telemetry").json()
    assert data["ai"]["model_installed"]
    assert data["ai"]["endpoint"] is None
    assert data["storage"]["data_dir"] is None
    for kind in ("hot", "cold"):
        assert data["backups"][kind]["location"] is None
        assert data["backups"][kind]["last"] is None


def test_alert_ownership_and_pages(api):
    from conftest import ingest, make_key

    ingest(api, make_key(api), [
        {"event_type": "process_start", "data": {"hostname": name, "process": "mimikatz.exe",
                                                 "command": "mimikatz.exe"}} for name in ("one", "two")
    ])
    page = api.get("/alerts?limit=1&owner=unassigned").json()
    assert page["has_more"] and page["can_claim"]
    first = page["alerts"][0]["id"]
    other = api.get("/alerts?limit=1&offset=1").json()["alerts"][0]["id"]
    assert first != other
    assert api.get("/alerts?offset=-1").status_code == 422
    assert api.get("/alerts?owner=invalid").status_code == 422
    assert api.post("/alerts/missing/claim").status_code == 404
    assert api.post(f"/alerts/{first}/claim").status_code == 200
    assert api.post(f"/alerts/{first}/claim").status_code == 409
    assert [a["id"] for a in api.get("/alerts?owner=mine").json()["alerts"]] == [first]
    assert first not in [a["id"] for a in api.get("/alerts?owner=unassigned").json()["alerts"]]
    assert api.patch(f"/alerts/{other}", {"status": "closed", "note": "lab"}).status_code == 200
    assert api.post(f"/alerts/{other}/claim").status_code == 409
    reader = make_user(api, email="viewer@example.test", role="read_only")
    session = login_user(api.raw(), reader["email"], reader["temp"])
    assert not api.get("/alerts").json()["can_claim"]
    assert api.get("/alerts?owner=mine").json()["alerts"] == []
    assert api.raw().post(f"/api/alerts/{first}/claim", headers={"X-CSRF-Token": session["csrf"]}).status_code == 403


def test_handoff_and_competing_assignment(api):
    alert = api.post("/honeypot/simulate", {}).json()["alert_id"]
    path = f"/alerts/{alert}"
    investigator = make_user(api, email="shift@example.test")
    assert api.post(path + "/claim").status_code == 200
    assert api.post(path + "/take-action", {"action": "assign_to_me"}).status_code == 409
    assert api.patch(path, {"status": "closed", "note": "   "}).status_code == 422
    assert api.patch(path, {"status": "triaged", "assignee": "missing@example.test"}).status_code == 422
    assert api.patch(path, {"assignee": investigator["email"]}).status_code == 200
    assert api.patch(path, {"assignee": "", "expected_owner": api.user["email"]}).status_code == 409
    assert api.get(path).json()["assignee"] == investigator["email"]
    session = login_user(api.raw(), investigator["email"], investigator["temp"])
    headers = {"X-CSRF-Token": session["csrf"]}
    assert api.raw().patch("/api" + path, json={"assignee": api.user["email"]}, headers=headers).status_code == 403
    release = {"status": "triaged", "assignee": "", "expected_owner": investigator["email"], "note": "Follow up"}
    assert api.raw().patch("/api" + path, json=release, headers=headers).status_code == 200
    row = api.get(path).json()
    assert row["status"] == "triaged" and not row["assignee"]
    assert api.raw().post("/api" + path + "/claim", headers=headers).status_code == 200


def test_alert_writes_rollback_on_audit_failure(api, monkeypatch):
    from nyx4r4 import routes_ops, routes_v1
    from nyx4r4.security import verify_audit_chain

    alert = api.post("/honeypot/simulate", {}).json()["alert_id"]
    path = f"/alerts/{alert}"
    before = api.get(path).json()

    def unavailable(*args, **kwargs):
        raise RuntimeError("audit unavailable")

    for module in (routes_ops, routes_v1):
        monkeypatch.setattr(module, "audit", unavailable)
    for response in (
        api.post(path + "/claim"),
        api.patch(path, {"status": "resolved", "note": "lab"}),
        api.post(path + "/take-action", {"action": "open_case"}),
    ):
        assert response.status_code == 500
        assert response.json() == {"detail": "internal error"}
    after = api.get(path).json()
    for field in ("assignee", "status", "incidents", "updated_at"):
        assert after[field] == before[field]
    assert verify_audit_chain(api.user["tenant_id"])[0]
