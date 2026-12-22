import hashlib
import json
from pathlib import Path
from nyx4r4.db import get_db, unj
from nyx4r4.pipeline import ingest_event
from nyx4r4.fingerprints import identify
from nyx4r4 import signals, baseline, inventory
from nyx4r4.security import utcnow

HELLO = {
    "version": 771,
    "ciphers": [2570, 4865, 4866],
    "extensions": [0, 43, 16, 13, 10, 11],
    "groups": [29],
    "point_formats": [0],
    "supported_versions": [772],
    "signature_algorithms": [1027],
    "alpn": ["h2"],
}


def test_fingerprints(api):
    t = api.user["tenant_id"]
    f = identify({"client_hello": HELLO})
    assert f["ja3"] == hashlib.md5(b"771,4865-4866,0-43-16-13-10-11,29,0", usedforsecurity=False).hexdigest()
    short = lambda s: hashlib.sha256(s).hexdigest()[:12]
    assert f["ja4"] == "t13d0206h2_" + short(b"1301,1302") + "_" + short(b"000a,000b,000d,002b_0403")
    for i in [1, 2]:
        ingest_event(
            t,
            "flow",
            {
                "event_type": "tls",
                "data": {"client_hello": HELLO, "host": f"web{i}", "src_ip": f"192.0.2.{i}"},
            },
        )
    view = api.get("/signals").json()
    assert view["fingerprints"][0]["ips"] == 2
    assert view["signals"]
    assert (
        api.post("/signals/history", {"value": f["ja3"]}).json()["observations"][0]["host"].startswith("web")
    )
    assert f["ja3"] in api.get("/graph?entity=host:web1").text
    assert api.post("/indicators", {"ioc_type": "ja3", "value": f["ja3"]}).json()["prior_matches"] == 2
    assert not signals.retro("other", "ja3", f["ja3"])
    for obj in (
        [],
        None,
        False,
        {"version": 771, "ciphers": [1] * 513},
        {"version": 771, "extensions": [{}]},
    ):
        assert not identify({"client_hello": obj})
    assert api.post("/indicators", {"ioc_type": "ja4", "value": "invalid"}).status_code == 422


def test_baseline(api):
    t = api.user["tenant_id"]
    for i in range(34):
        ingest_event(t, "flow", {"event_type": "flow", "data": {"host": "fixture", "bytes": 100 + i}})
    r = api.post("/signals/train", {})
    assert r.status_code == 200, r.text
    model = api.post("/signals/export", {}).json()
    assert model["samples"] == 34
    assert baseline.score(model, baseline.features({"host": "fixture", "bytes": 110}, 0))["votes"] < 2
    assert api.post("/signals/train", {"site": "other"}).status_code == 422
    assert api.post("/signals/export", {"device": "server"}).status_code == 422
    hit = ingest_event(
        t,
        "flow",
        {
            "event_type": "flow",
            "severity": 9,
            "data": {"host": "fixture", "bytes": 90000000, "dst_port": 443},
        },
    )
    assert hit["alerts"]
    assert "reconstruction" in api.get("/signals").text
    assert not signals.setting("other", "model:" + baseline.scope(None, None), {})


def test_advisory_and_inventory(api):
    row = {
        "name": "example",
        "version": "1",
        "cve": "CVE-2026-10001",
        "epss": 0.8,
        "kev": True,
        "published": utcnow()[:10],
        "malicious": True,
    }
    assert api.post("/signals/feed", {"items": [row], "internal": ["exampel"]}).status_code == 200
    inv = api.post("/signals/inventory", {"packages": [{"name": "example", "version": "1"}]}).json()
    assert inv["findings"][0]["name_review"] == ["exampel"]
    for k in ("spdx", "cyclonedx"):
        assert row["cve"] in json.dumps(inv[k])
    assert len(inventory.project()) == len(api.post("/signals/inventory", {}).json()["spdx"]["packages"]) > 10
    assert api.get("/signals").json()["velocity"] == [1, 0]
    assert ingest_event(
        api.user["tenant_id"], "agent", {"event_type": "host_inventory", "data": {"packages": [row]}}
    )["alerts"]
    for bad in ("../../x", "https://example.org", "foo\n", "a" * 121):
        assert api.post("/signals/feed", {"items": [{**row, "name": bad}]}).status_code == 422
    assert api.post("/signals/inventory", {"packages": [row] * 2001}).status_code == 422


def test_dns(api):
    body = {"domain": "example.test", "host": "host"}
    assert api.post("/signals/resolve", body).json()["action"] == "pass"
    assert (
        api.post(
            "/indicators", {"ioc_type": "domain", "value": "example.test", "tags": ["blocked"]}
        ).status_code
        == 200
    )
    assert (
        api.post(
            "/signals/dns",
            {
                "enabled": True,
                "overrides": {"host": {"example.test": "pass"}, "*": {"other.test": "sinkhole"}},
            },
        ).status_code
        == 200
    )
    assert api.post("/signals/resolve", body).json()["action"] == "pass"
    assert api.post("/signals/resolve", {**body, "host": "other"}).json()["action"] == "sinkhole"
    assert api.post("/signals/resolve", {**body, "domain": "other.test"}).json()["action"] == "sinkhole"
    assert api.post("/signals/resolve", {"domain": "http://127.0.0.1/"}).status_code == 422
    assert api.post("/signals/rpz", {"host": "host"}).json()["records"] == ["other.test CNAME ."]
    assert signals.dns("other", "host", "other.test")["action"] == "pass"


def test_dlp(api):
    token = "ExampleTokenAlphabet123456789"
    suffix = hashlib.sha1(token.encode(), usedforsecurity=False).hexdigest()[5:]
    result = api.post("/dlp/scan", {"text": token, "offline_range": suffix + ":2"}).json()
    assert token not in json.dumps(result)
    assert result["sarif"]["runs"][0]["results"][0]["ruleId"] == "known-secret"
    assert "entropy" in api.post("/dlp/scan", {"text": token}).json()["findings"]
    assert api.post("/dlp/scan", {"text": "x", "offline_range": "https://example.org"}).status_code == 422


def test_canary(api):
    item = api.post(
        "/deception/tokens", {"kind": "fake_credential", "host": "billing", "location": "db:demo"}
    ).json()
    assert item["embed"]["asset"] == "billing"
    resp = api.raw().post("/deception", headers={"X-API-Key": item["token"]})
    assert resp.status_code == 404
    event = get_db().required(
        "SELECT raw_json FROM events WHERE event_type='honeytoken_access' AND tenant_id=?",
        (api.user["tenant_id"],),
    )
    assert unj(event["raw_json"], {})["placement_host"] == "billing"
    assert item["token"] not in event["raw_json"]
    assert item["id"] in api.get("/alerts").text


def test_posture(tmp_path, monkeypatch):
    import runpy

    mod = runpy.run_path(str(Path(__file__).parents[1] / "agent/nyx4r4_agent.py"))
    cls = next(x for x in mod.values() if isinstance(x, type) and hasattr(x, "collect_posture"))
    obj = cls.__new__(cls)
    obj.hostname = "sample"
    obj.seen = {"startup": {"/synthetic": [1]}}
    monkeypatch.setattr(mod["platform"], "system", lambda: "Linux")
    data = obj.collect_posture()[0]["data"]
    assert data["persistence_changes"] and len(data["persistence_changes"]) <= 32
    assert not obj.collect_posture()


def test_review_drift(api):
    t = api.user["tenant_id"]
    for i in range(32):
        ingest_event(t, "flow", {"event_type": "flow", "data": {"host": "fixture", "bytes": 100 + i}})
    assert api.post("/signals/train", {}).status_code == 200
    for i in range(10):
        result = ingest_event(
            t,
            "flow",
            {
                "event_type": "flow",
                "severity": 9,
                "data": {"host": "fixture", "bytes": 90000000, "dst_port": 443},
            },
        )
        new = get_db().required(
            "SELECT id FROM alerts WHERE tenant_id=? AND rule_key='signal-novel' AND status='new'", (t,)
        )
        assert new["id"] in result["alerts"]
        assert (
            api.patch(
                "/alerts/" + new["id"],
                {"status": "resolved" if i < 5 else "false_positive", "note": "fixture"},
            ).status_code
            == 200
        )
    assert api.get("/signals").json()["drift"]["warning"]
    assert get_db().one("SELECT id FROM alerts WHERE tenant_id=? AND rule_key='signal-drift'", (t,))


def test_isolated_inventory_and_payload_limits(api):
    assert api.post("/signals/inventory", {"host": "missing"}).status_code == 422
    assert (
        api.post(
            "/signals/feed", {"items": [{"name": "example", "version": "1", "malicious": True, "cve": []}]}
        ).status_code
        == 422
    )
    assert api.post("/signals/deserialize", {"model": "not loaded"}).status_code == 404
    assert (
        api.post("/signals/dns", {"enabled": True, "overrides": {"*": {"../../bad": "pass"}}}).status_code
        == 422
    )
    assert api.post("/dlp/scan", {"text": "x" * 65537}).status_code in (413, 422)
    ingest_event(
        api.user["tenant_id"],
        "agent",
        {
            "event_type": "host_inventory",
            "data": {"host": "lab", "packages": [{"name": "sample", "version": "1"}]},
        },
    )
    assert api.post("/signals/inventory", {"host": "lab"}).json()["spdx"]["packages"][0]["name"] == "sample"


def test_scheduled_replay(api):
    tenant = api.user["tenant_id"]
    ingest_event(tenant, "flow", {"event_type": "flow", "data": {"src_ip": "192.0.2.7"}})
    get_db().execute(
        "INSERT INTO indicators(id,tenant_id,ioc_type,value,confidence,source,created_at) VALUES(?,?,?,?,?,?,?)",
        ("test-indicator", tenant, "ip", "192.0.2.7", 0.8, "fixture", utcnow()),
    )
    assert signals.drain("other") == 0
    assert signals.drain(tenant) == 1
    assert signals.drain(tenant) == 0
    assert get_db().one("SELECT id FROM alerts WHERE tenant_id=? AND rule_key='signal-retro-ip'", (tenant,))
