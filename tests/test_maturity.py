from concurrent.futures import ThreadPoolExecutor

from nyx4r4.db import get_db
from nyx4r4.defense import _block_ip, is_blocked_ip
from nyx4r4.security import verify_audit_chain


def test_synthetic_storm_and_undo(api):
    t = api.user["tenant_id"]

    def attempt(i):
        return _block_ip(t, f"192.0.2.{i}", kind="ids_ips", source="training")

    path = "/response-safety"
    assert (
        api.post(
            path, dict(operation="configure", rule="defense:ids_ips", limit=3)
        ).status_code
        == 200
    )
    with ThreadPoolExecutor(8) as pool:
        assert sum(pool.map(attempt, range(1, 21))) == 3
    state = api.get(path).json()
    assert state["rules"][0]["paused"] and len(state["blocks"]) == 3
    assert state["rules"][0]["rule"] == "defense:ids_ips"
    b = state["blocks"][0]
    assert is_blocked_ip(b["target"], t)
    assert api.post(path, dict(operation="undo", seq=b["seq"])).status_code == 200
    assert not is_blocked_ip(b["target"], t)
    assert not attempt(22)
    assert (
        api.post(path, dict(operation="clear", rule="defense:ids_ips")).status_code
        == 200
    )
    assert attempt(23)
    assert api.post(path, dict(operation="pause")).status_code == 200
    assert not attempt(24)
    assert api.post(path, dict(operation="clear")).status_code == 200
    assert attempt(25)
    assert verify_audit_chain(t)[0]


def test_global_limit_and_conflicting_edits(api):
    path = "/response-safety"
    t = api.user["tenant_id"]
    assert (
        api.post(
            path, dict(operation="configure", global_limit=1, rule_limit=2)
        ).status_code
        == 200
    )
    assert _block_ip(t, "192.0.2.1", kind="email", source="test")
    assert not _block_ip(t, "192.0.2.2", kind="honeypot", source="test")
    state = api.get(path).json()
    assert state["paused"]
    get_db().execute("UPDATE indicators SET confidence=1 WHERE tenant_id=?", (t,))
    assert (
        api.post(
            path, dict(operation="undo", seq=state["blocks"][0]["seq"])
        ).status_code
        == 409
    )
    assert is_blocked_ip("192.0.2.1", t)


def test_restore_and_scheduled_failure(api, monkeypatch):
    from nyx4r4.drills import restore_drill
    from nyx4r4.backups import create_backup
    from nyx4r4.config import settings
    from nyx4r4.maintenance import run_maintenance
    from nyx4r4.security import audit

    t = api.user["tenant_id"]
    audit(t, "test", "fixture")
    archive = settings.backup_dir / create_backup()["name"]
    assert restore_drill(archive)["files"] >= 1
    archive.write_bytes(b"bad backup")
    monkeypatch.setenv("NYX4R4_DRILL_RESTORE", "1")
    run_maintenance()
    run_maintenance()
    assert (
        get_db().required(
            "SELECT count FROM alerts WHERE tenant_id=? AND rule_key='signal-drill-restore'",
            (t,),
        )["count"]
        == 1
    )


def test_validation_regression(api):
    from nyx4r4.drills import validation, scheduled

    t = api.user["tenant_id"]
    result = validation(t)
    assert result["ok"], result
    get_db().execute(
        "UPDATE rules SET status='draft' WHERE tenant_id=? AND rule_key='nyx-1001'",
        (t,),
    )
    result = scheduled(t, "2026-01-01", "validation")
    assert result["failed"] == ["nyx-1001"]
    assert get_db().one(
        "SELECT id FROM alerts WHERE tenant_id=? AND rule_key='signal-drill-validation'",
        (t,),
    )
    assert not get_db().one(
        "SELECT 1 FROM events WHERE tenant_id=? AND source='synthetic'", (t,)
    )


def test_contract(api):
    doc = api.get("/v1/openapi.json").json()
    assert "/api/response-safety" in doc["paths"]


def test_shift_and_policy(api):
    assert api.post("/handover", {"note": " Review case 5 "}).is_success
    assert api.get("/handover").json()["notes"][0]["note"] == "Review case 5"
    assert api.post("/handover", {"note": " "}).status_code == 422
    assert api.post("/response-safety", dict(operation="tier", tier="basic")).is_success
    assert api.get("/response-safety").json()["tier"] == "basic"
    policy = dict(events=30, captures=10, cases=180, audit=365, alerts=90)
    assert api.post("/retention-policy", policy).is_success
    assert api.get("/retention-policy").json() == policy
    assert api.post("/retention-policy", dict(policy, events=True)).status_code == 422
    assert "trend" in api.get("/fusion").json()


def test_snapshot(api):
    cid = api.post("/incidents", {"title": "Synthetic incident"}).json()["id"]
    path = "/incidents/" + cid
    result = api.patch(path, {"status": "closed", "close_reason": "checked"})
    assert result.is_success, result.text
    assert api.get(path).json()["closure_report"]["close_reason"] == "checked"


def test_digest(monkeypatch):
    from nyx4r4 import ai_runtime as runtime
    import pytest, json

    monkeypatch.setenv("NYX4R4_MODEL_DIGESTS", json.dumps({"test": "a" * 64}))
    monkeypatch.setattr(
        runtime,
        "_http_json",
        lambda *a: {"models": [dict(name="test", digest="a" * 64)]},
    )
    runtime.verify_manifest("test")
    with pytest.raises(runtime.RuntimeUnavailable):
        runtime.verify_manifest("other")
    monkeypatch.setattr(
        runtime,
        "_http_json",
        lambda *a: {"models": [dict(name="test", digest="b" * 64)]},
    )
    with pytest.raises(runtime.RuntimeUnavailable):
        runtime.verify_manifest("test")


def test_directory(api):
    from nyx4r4.security import utcnow

    db = get_db()
    db.execute(
        "INSERT INTO identities(id,tenant_id,username,created_at,updated_at) VALUES(?,?,?,?,?)",
        ("subject", api.user["tenant_id"], "fixture", utcnow(), utcnow()),
    )
    path = "/subject/subject"
    assert (
        api.post(path, dict(operation="export")).json()["identity"]["username"]
        == "fixture"
    )
    assert api.post(path, dict(operation="erase_directory")).status_code == 422
    assert api.post(
        path, dict(operation="erase_directory", confirm="subject")
    ).is_success
    assert api.post(path, dict(operation="export")).status_code == 404


def test_page_once(api, monkeypatch):
    from nyx4r4 import paging
    from nyx4r4.pipeline import _notify

    calls = []

    class Local:
        status = 200

        def __init__(self, host, port, timeout):
            assert host == "127.0.0.1"

        def request(self, *args):
            calls.append(args)

        def getresponse(self):
            return self

        def close(self):
            pass

    monkeypatch.setattr(paging.http.client, "HTTPConnection", Local)
    monkeypatch.setenv("NYX4R4_PAGER_PORT", "12345")
    _notify(api.user["tenant_id"], "sample", "private title", "critical", 98)
    paging.deliver()
    paging.deliver()
    assert len(calls) == 1 and "private" not in str(calls)
