"""End-to-end account transitions and live console regressions."""

from conftest import login_raw
from nyx4r4.db import get_db
from nyx4r4.security import totp_now, totp_verify, utcnow


def enroll(api):
    secret = api.post("/auth/mfa/enroll").json()["secret"]
    result = api.post("/auth/mfa/confirm", {"code": totp_now(secret)})
    assert result.status_code == 200
    return secret, result.json()["recovery_codes"]


def test_recovery_consumption_is_shared_between_endpoints(api):
    secret, codes = enroll(api)
    assert api.post("/auth/mfa/enroll").status_code == 409
    client = api.raw()
    challenge = login_raw(client, api.password)["challenge"]
    first = client.post("/api/auth/mfa", json={"challenge": challenge, "code": codes[0]})
    assert first.status_code == 200 and first.json()["remaining_codes"] == len(codes) - 1
    fresh = login_raw(client, api.password)["challenge"]
    for route in ("mfa", "recovery"):
        assert client.post("/api/auth/" + route, json={"challenge": fresh, "code": codes[0]}).status_code == 401
    assert client.post("/api/auth/mfa", json={"challenge": fresh, "code": totp_now(secret)}).status_code == 200


def test_failed_session_creation_rolls_back_mfa(api, monkeypatch):
    from nyx4r4 import routes_auth
    _, codes = enroll(api)
    client = api.raw()
    body = {"challenge": login_raw(client, api.password)["challenge"], "code": codes[0]}

    def unavailable(*args, **kwargs):
        from fastapi import HTTPException
        raise HTTPException(status_code=503, detail="session unavailable")

    with monkeypatch.context() as patch:
        patch.setattr(routes_auth, "issue_session", unavailable)
        assert client.post("/api/auth/mfa", json=body).status_code == 503
    assert client.post("/api/auth/mfa", json=body).status_code == 200


def test_password_change_cancels_pending_challenges(api):
    secret, _ = enroll(api)
    challenge = login_raw(api.raw(), api.password)["challenge"]
    assert api.post("/auth/password", {"current_password": api.password,
                                       "new_password": "Updated-Example-Password-19!"}).status_code == 200
    assert api.post("/auth/mfa", {"challenge": challenge, "code": totp_now(secret)}).status_code == 401


def test_totp_rejects_non_ascii_digits():
    assert not totp_verify("JBSWY3DPEHPK3PXP", "１２３４５６")
    assert not totp_verify("", "123456")


def test_stream_stops_after_revocation(api):
    from nyx4r4.app import _stream_authorized
    db = get_db()
    row = db.one("SELECT id AS session_id, user_id AS id, tenant_id FROM sessions WHERE revoked=0")
    assert _stream_authorized(row)
    db.execute("UPDATE sessions SET revoked=1 WHERE id=?", (row["session_id"],))
    assert not _stream_authorized(row)


def test_stream_delivers_all_alerts_with_same_timestamp(api):
    from nyx4r4.app import _stream_batch
    db = get_db()
    tenant = api.user["tenant_id"]
    cursor = db.one("SELECT COALESCE(MAX(rowid),0) AS n FROM alerts")["n"]
    now = utcnow()
    for i in range(46):
        db.execute("INSERT INTO alerts (id, tenant_id, rule_key, title, severity, dedup_key,"
                   " first_seen, last_seen, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                   (str(i), tenant if i != 3 else "other", "test", "example", "high", str(i), now, now, now, now))
    ids = []
    while batch := _stream_batch(tenant, cursor):
        assert len(batch) <= 20
        ids.extend(item["id"] for item in batch)
        cursor = batch[-1]["cursor"]
    assert ids == [str(i) for i in range(46) if i != 3]
