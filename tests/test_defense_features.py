"""Zero-trust, honeypot scenarios, IDS/IPS, email, integrations, OSINT, CA, updates."""
from __future__ import annotations

from conftest import make_key


def _tenant_id():
    from nyx4r4.db import get_db
    return get_db().one("SELECT id FROM tenants ORDER BY created_at LIMIT 1")["id"]


def test_honeypot_scenarios_and_auto_block(api, monkeypatch):
    from nyx4r4.config import settings
    monkeypatch.setattr(settings, "deployment", "in-house")
    from nyx4r4 import honeypot
    r = api.patch("/defense/honeypot/config", {"scenario": "banking", "organization": "Test Bank Ltd",
                                               "city": "Dhaka", "country": "Bangladesh"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["config"]["resolved_scenario"] == "banking"
    assert any("core/" in d["path"] for d in body["decoys"])
    assert any("Test Bank Ltd" in str(d["fake_data"]) for d in body["decoys"])
    status = api.get("/honeypot").json()
    assert status["config"]["organization"] == "Test Bank Ltd"
    assert len(status["scenarios"]) >= 8
    bad = api.patch("/defense/honeypot/config", {"scenario": "not-a-scenario"})
    assert bad.status_code == 422
    # Auto from country picks a known scenario.
    auto = api.patch("/defense/honeypot/config", {"scenario": "auto", "country": "Bangladesh"})
    assert auto.status_code == 200 and auto.json()["config"]["resolved_scenario"] == "bangladesh"

    tenant_id = _tenant_id()
    hit = honeypot.record_hit(tenant_id, "finance/bkash-settlement.csv", "GET", "203.0.113.7", "scanner")
    assert hit["alert_id"]
    assert hit["auto_response"]["immediate"] is True
    assert any(a["action"] == "block_ip" for a in hit["auto_response"]["actions"])
    actions = api.get("/defense/actions").json()["actions"]
    assert any(a["kind"] == "honeypot" and a["action"] == "auto_response" for a in actions)
    db_rows = api.get("/defense/overview").json()
    assert db_rows["blocked_indicators"] >= 1
    incidents = api.get("/incidents").json()["incidents"]
    assert len(incidents) == 1 and "Honeypot interaction" in incidents[0]["title"]
    from nyx4r4 import defense
    assert defense.is_blocked_ip("203.0.113.7") is True


def test_zero_trust_assets_and_osi(api):
    r = api.post("/defense/assets", {"hostname": "core-sw-01", "ip": "10.20.0.2",
                                     "asset_type": "network_device", "criticality": "critical",
                                     "site": "Dhaka", "tags": ["lan", "network"]})
    assert r.status_code == 200, r.text
    assert r.json()["asset_type"] == "network_device"
    assert "guide" in r.json()
    bad = api.post("/defense/assets", {"hostname": "bad host!", "asset_type": "router"})
    assert bad.status_code == 422
    mobile = api.post("/defense/assets", {"hostname": "emp-iphone-01", "asset_type": "iphone",
                                          "site": "Dhaka"})
    assert mobile.status_code == 200 and mobile.json()["asset_type"] == "mobile"
    listing = api.get("/defense/assets").json()
    assert listing["counts"]["network_device"] >= 1 and listing["counts"]["mobile"] >= 1
    assert "network_device" in listing["types"]

    denied = api.post("/defense/zero-trust/evaluate", {"hostname": "unknown-box", "ip": "10.20.9.9"})
    assert denied.status_code == 200, denied.text
    assert denied.json()["decision"] == "deny"
    assert denied.json()["alerts"]
    allowed = api.post("/defense/zero-trust/evaluate", {"hostname": "core-sw-01", "mfa": True})
    assert allowed.status_code == 200
    assert allowed.json()["decision"] in ("allow", "step_up")
    # Agentless network device with no recent event is unmonitored but not missing an agent.
    row = next(a for a in listing["assets"] if a["hostname"] == "core-sw-01")
    assert row["needs_agent"] is False
    # Ingest events so OSI layers get counts.
    key = make_key(api)
    from conftest import ingest
    ingest(api, key, [{"event_type": "network_flow", "data": {"hostname": "core-sw-01"}},
                      {"event_type": "email_scanned", "data": {"hostname": "mail-01"}}], source="test")
    osi = api.get("/defense/osi").json()
    assert len(osi["layers"]) == 7
    layer3 = next(l for l in osi["layers"] if l["layer"] == 3)
    assert layer3["event_count"] >= 1
    assert osi["covered_layers"] >= 1


def test_ids_ips_block_and_email_block(api):
    cfg = api.patch("/defense/config", {"ids_ips": {"mode": "block"}, "email": {"mode": "block"}})
    assert cfg.status_code == 200, cfg.text
    bad = api.patch("/defense/config", {"ids_ips": {"mode": "off"}})
    assert bad.status_code == 422

    ids = api.post("/defense/ids/inspect", {
        "src_ip": "203.0.113.8", "hostname": "edge-01",
        "url": "/search?q=union select password from users", "user_agent": "sqlmap/1.7"})
    assert ids.status_code == 200, ids.text
    body = ids.json()
    assert body["findings"] >= 2
    assert "203.0.113.8" in body["blocked"]
    assert body["alerts"]
    alerts = api.get("/alerts?rule_prefix=nyx-1020").json()["alerts"]
    assert alerts

    mail = api.post("/defense/email/analyze", {
        "sender": "billing@bad.xyz", "recipient": "finance@example.com",
        "subject": "Urgent: verify your account", "reply_to": "reply@other-domain.com",
        "body": "Please login now at http://bad.xyz/login and confirm your identity",
        "headers": {"spf": "fail", "dmarc": "fail"},
        "attachments": [{"name": "invoice.exe"}]})
    assert mail.status_code == 200, mail.text
    mb = mail.json()
    assert mb["severity"] in ("high", "critical")
    assert "billing@bad.xyz" in mb["blocked"]
    assert "bad.xyz" in mb["blocked"]
    assert mb["alerts"]
    from nyx4r4.db import get_db
    row = get_db().one("SELECT id FROM indicators WHERE tenant_id=? AND ioc_type='email' AND value='billing@bad.xyz'"
                       " AND tags_json LIKE '%blocked%'", (_tenant_id(),))
    assert row


def test_payment_erp_integrations_and_webhook(api, admin):
    integ = api.get("/defense/integrations").json()
    ids = {i["id"] for i in integ["integrations"]}
    assert {"bkash", "nagad", "stripe", "erpnext", "odoo", "hibp", "dehashed", "x_api"} <= ids
    # Required API key blocks enabling.
    no_key = api.put("/defense/integrations/stripe", {"enabled": True})
    assert no_key.status_code == 422
    ok = api.put("/defense/integrations/custom_payment", {"enabled": True, "mode": "block", "threshold": 1000})
    assert ok.status_code == 200, ok.text
    assert "api_key" not in str(ok.json().get("integration", {})).lower() or ok.json()["integration"]["api_key_set"] is False
    erp = api.put("/defense/integrations/custom_erp", {"enabled": True})
    assert erp.status_code == 200

    key = make_key(api)
    raw = admin["client"]
    unauth = raw.post("/api/integrations/custom_payment/events", json={"event_type": "refund"})
    assert unauth.status_code == 401
    r = raw.post("/api/integrations/custom_payment/events", headers={"X-API-Key": key}, json={
        "event_type": "refund", "amount": 5000, "source_ip": "203.0.113.20", "user": "merchant-1",
        "status": "disputed"})
    assert r.status_code == 200, r.text
    assert r.json()["findings"] and "203.0.113.20" in r.json()["blocked"]
    assert r.json()["alerts"]
    r2 = raw.post("/api/integrations/custom_erp/events", headers={"X-API-Key": key}, json={
        "event_type": "privilege_change", "user": "erp-admin", "bulk": True, "record_count": 900})
    assert r2.status_code == 200, r2.text
    assert r2.json()["findings"] and r2.json()["alerts"]
    alerts = api.get("/alerts?rule_prefix=nyx-1035").json()["alerts"]
    assert alerts
    alerts = api.get("/alerts?rule_prefix=nyx-1036").json()["alerts"]
    assert alerts
    verified = api.get("/defense/integrations").json()
    item = next(i for i in verified["integrations"] if i["id"] == "custom_payment")
    assert item["last_event"]


def test_osint_social_breach_darkweb_and_employee_check(api):
    imp = api.post("/defense/osint/breach/import", {"source": "breach-2026", "records": [
        {"type": "email", "value": "Rahim@Example.com"}, {"type": "phone", "value": "+880 1711-000000"},
        {"type": "email", "value": "not-an-email"}]})
    assert imp.status_code == 200, imp.text
    assert imp.json()["imported"] == 2 and imp.json()["skipped"] == 1
    bad = api.post("/defense/osint/breach/import", {"records": []})
    assert bad.status_code == 422

    acc = api.post("/defense/osint/social", {"employee": "Rahim Uddin", "email": "rahim@example.com",
                                             "platform": "facebook", "handle": "rahim.uddin",
                                             "profile_url": "https://example.com/profile", "visibility": "public"})
    assert acc.status_code == 200, acc.text
    bad = api.post("/defense/osint/social", {"employee": "X", "platform": "facebook", "handle": "x"})
    assert bad.status_code == 422
    check = api.post("/defense/osint/social/check", {"online": False})
    assert check.status_code == 200, check.text
    assert check.json()["checked"][0]["visibility"] == "public"
    assert check.json()["alerts"]

    dw = api.post("/defense/osint/darkweb/check", {"email": "rahim@example.com",
                                                   "phone": "+880 1711-000000"})
    assert dw.status_code == 200, dw.text
    assert len(dw.json()["matches"]) == 2
    assert dw.json()["alerts"]

    emp = api.post("/defense/osint/employee-check", {"name": "Rahim Uddin", "email": "rahim@example.com",
                                                     "phone": "+8801711000000", "username": "rahim.uddin",
                                                     "department": "Finance"})
    assert emp.status_code == 200, emp.text
    body = emp.json()
    assert body["findings"] and body["risk_score"] > 0
    assert body["alerts"]
    assert api.get("/defense/osint/reports").json()["reports"]
    bad = api.post("/defense/osint/employee-check", {"name": "R"})
    assert bad.status_code == 422
    alerts = api.get("/alerts?rule_prefix=nyx-1037").json()["alerts"]
    assert alerts


def test_ca_certificate_download_and_update_helpers(api, admin):
    cert = admin["data_dir"] / "certs" / "nyx4r4.crt"
    cert.write_text("-----BEGIN CERTIFICATE-----\nAQIDBA==\n-----END CERTIFICATE-----\n")
    info = api.get("/defense/ca").json()
    assert info["available"] is True
    assert len(info["fingerprint"]) == 64
    assert "chrome" in info["guides"] and "firefox" in info["guides"]
    dl = admin["client"].get("/nyx4r4-ca.crt")
    assert dl.status_code == 200 and "BEGIN CERTIFICATE" in dl.text

    from nyx4r4 import updater
    digest = "a" * 64
    assert updater.validate_sha256(digest) == digest
    for bad in ("abc", "g" * 64, ""):
        try:
            updater.validate_sha256(bad)
            raise AssertionError("bad sha accepted")
        except ValueError:
            pass
    sums = updater.parse_sha256sums(f"{digest}  nyx4r4-1.0.0-source.tar.gz\n")
    assert sums == {"nyx4r4-1.0.0-source.tar.gz": digest}
    # Fake release response: no network, higher tag means update available.
    import nyx4r4.updater as upd
    orig_fetch, orig_text = upd.fetch_release, upd._fetch_text
    try:
        upd.fetch_release = lambda timeout=8.0: {
            "tag_name": "v9.9.9", "html_url": "https://github.com/ravxorsec/NYX4R4/releases/tag/v9.9.9",
            "assets": [{"name": "nyx4r4-9.9.9-source.tar.gz",
                        "browser_download_url": "https://github.com/ravxorsec/NYX4R4/releases/download/v9.9.9/x.tar.gz",
                        "size": 10},
                       {"name": "SHA256SUMS",
                        "browser_download_url": "https://github.com/ravxorsec/NYX4R4/releases/download/v9.9.9/SHA256SUMS",
                        "size": 64}]}
        upd._fetch_text = lambda url, timeout=6.0, limit=262144: f"{'b' * 64}  nyx4r4-9.9.9-source.tar.gz\n"
        res = api.post("/defense/update/check", {}).json()
        assert res["update_available"] is True and res["latest_version"] == "9.9.9"
        assert res["sha256sums"]["nyx4r4-9.9.9-source.tar.gz"] == "b" * 64
        status = api.get("/defense/update/status").json()
        assert status["latest_version"] == "9.9.9" and "steps" in status["instructions"]
    finally:
        upd.fetch_release, upd._fetch_text = orig_fetch, orig_text


def test_audit_edge_cases(api):
    # Re-registering an asset without type/criticality keeps the stored values.
    first = api.post("/defense/assets", {"hostname": "plc-line-1", "asset_type": "plc", "criticality": "critical"})
    assert first.status_code == 200, first.text
    again = api.post("/defense/assets", {"hostname": "plc-line-1", "ip": "10.30.0.5"})
    assert again.status_code == 200, again.text
    assert again.json()["asset_type"] == "plc"
    row = next(a for a in api.get("/defense/assets").json()["assets"] if a["hostname"] == "plc-line-1")
    assert row["asset_type"] == "plc" and row["criticality"] == "critical"

    # IDS: non-finite / huge / boolean ports never cause a 500, bad events rejected.
    from nyx4r4 import defense
    from nyx4r4.db import get_db
    tenant_id = get_db().one("SELECT id FROM tenants ORDER BY created_at LIMIT 1")["id"]
    res = defense.inspect_ids(tenant_id, {"src_ip": "203.0.113.31", "dst_port": float("inf"),
                                          "ports": [float("inf"), 10 ** 30, True, "65536", 443]}, "test")
    assert res["analyzed"] == 1
    huge = api.post("/defense/ids/inspect", {"src_ip": "203.0.113.32", "dst_port": 10 ** 30,
                                             "destination_port": True, "ports": [10 ** 30, "65536", 443]})
    assert huge.status_code == 200, huge.text
    assert api.post("/defense/ids/inspect", {"events": []}).status_code == 422
    assert api.post("/defense/ids/inspect", {"events": [1, "x", None]}).status_code == 422

    # Email headers are matched case-insensitively.
    mail = api.post("/defense/email/analyze", {
        "sender": "alerts@example.org", "subject": "Notice",
        "headers": {"SPF": "fail", "DMARC": "fail"}})
    assert mail.status_code == 200, mail.text
    types = {f["type"] for f in mail.json()["findings"]}
    assert "email_auth_fail" in types

    # Breach import merges its tags into an existing indicator instead of skipping it.
    added = api.post("/indicators", {"ioc_type": "email", "value": "merge@example.com", "tags": ["feed-a"]})
    assert added.status_code == 200, added.text
    imp = api.post("/defense/osint/breach/import", {"records": [
        {"type": "email", "value": "Merge@Example.com"}]})
    assert imp.status_code == 200, imp.text
    assert imp.json()["imported"] == 1
    ind = get_db().one("SELECT tags_json FROM indicators WHERE tenant_id=? AND ioc_type='email'"
                       " AND value='merge@example.com'", (tenant_id,))
    assert "feed-a" in ind["tags_json"] and "breach" in ind["tags_json"]

    # Social profile URLs with credentials are rejected.
    cred = api.post("/defense/osint/social", {"employee": "Rahim Uddin", "platform": "facebook",
                                              "handle": "rahim.uddin",
                                              "profile_url": "https://user:pass@example.com/profile"})
    assert cred.status_code == 422

    # Weekly update summary reads the cached result when the check is skipped.
    from nyx4r4 import maintenance, updater
    orig = updater.weekly_update_check
    try:
        updater.weekly_update_check = lambda force=False, now=None: {
            "skipped": True, "next_check_in": 100,
            "last": {"latest_version": "9.9.9", "update_available": True}}
        summary = maintenance.run_maintenance(check_updates=True)
        uc = summary["update_check"]
        assert uc["skipped"] is True and uc["latest"] == "9.9.9" and uc["available"] is True
    finally:
        updater.weekly_update_check = orig


def test_public_decoy_requires_unambiguous_active_owner(api):
    from nyx4r4.db import get_db
    raw = api.raw()
    path = "/honeypot/hr/payroll-2026.xlsx"
    assert api.get("/honeypot").json()["base_path"] == "/honeypot"
    assert api.patch("/defense/honeypot/config", {"enabled": False}).status_code == 200
    assert raw.get(path).status_code == 404
    assert not api.get("/defense/honeypot").json()["base_path"]
    assert api.patch("/defense/honeypot/config", {"enabled": True}).status_code == 200
    other = api.post("/tenants", {"name": "Second", "slug": "second"}).json()["id"]
    for status in ("active", "suspended"):
        get_db().execute("UPDATE tenants SET status=? WHERE id=?", (status, other))
        assert raw.get(path).status_code == 404
        assert raw.post(path, json={}).status_code == 404
        assert not api.get("/honeypot").json()["base_path"]
    assert not get_db().one("SELECT id FROM events WHERE source='honeypot'")
    assert not get_db().one("SELECT id FROM incidents")
    # A token identifies its tenant even when a bare decoy path cannot.
    token = api.post("/deception/tokens", {"kind": "fake_credential"}).json()["token"]
    assert raw.post("/deception", headers={"X-API-Key": token}).status_code == 404
    assert get_db().query("SELECT tenant_id FROM events WHERE source='deception'") == [
        {"tenant_id": api.user["tenant_id"]}]


def test_training_suppresses_decoy_response(api, monkeypatch):
    from nyx4r4 import honeypot
    from nyx4r4.config import settings
    monkeypatch.setenv("NYX4R4_DEPLOYMENT", "in-house")
    monkeypatch.setattr(settings, "deployment", "training")
    hit = honeypot.record_hit(api.user["tenant_id"], "example", "GET", "203.0.113.7", "fixture")
    assert hit["alert_id"] and hit["auto_response"]["reason"] == "training"
    assert not api.get("/incidents").json()["incidents"]
    assert api.get("/defense/overview").json()["blocked_indicators"] == 0


def test_decoy_policy_persists_and_audit_is_atomic(api, monkeypatch):
    import pytest
    from nyx4r4 import honeypot
    from nyx4r4.config import settings
    from nyx4r4.security import verify_audit_chain

    tenant = api.user["tenant_id"]
    monkeypatch.setattr(settings, "deployment", "in-house")
    route = "/defense/honeypot/config"
    assert api.patch(route, {"auto_respond": "false"}).status_code == 422
    assert api.patch(route, {"auto_respond": False}).json()["config"]["auto_respond"] is False
    assert api.patch(route, {"city": "Lab"}).json()["config"]["auto_respond"] is False
    hit = honeypot.record_hit(tenant, "test", "GET", "192.0.2.2", "fixture")
    assert hit["alert_id"] and "auto_response" not in hit
    from nyx4r4.ai_automation import evaluate_alert
    evaluate_alert(tenant, hit["alert_id"], force=True)
    assert not api.get("/incidents").json()["incidents"]
    assert api.get("/defense/overview").json()["blocked_indicators"] == 0

    def unavailable(*args, **kwargs):
        raise RuntimeError("audit unavailable")

    monkeypatch.setattr(honeypot, "audit", unavailable)
    with pytest.raises(RuntimeError, match="audit unavailable"):
        honeypot.save_config(tenant, {"enabled": False, "auto_respond": True}, "fixture")
    config = honeypot.get_config(tenant)
    assert config["enabled"] is True and config["auto_respond"] is False
    assert verify_audit_chain(tenant)[0]
