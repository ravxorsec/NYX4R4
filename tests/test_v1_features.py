"""Tests for v1 platform features: network settings, agent install, onboarding,
honeypot, flow analysis, DLP host policies, TI air-gap, AI hunting, playbooks,
take-action, tenant updates, and roles."""
from __future__ import annotations

import re

from conftest import ingest, make_key, make_user


def test_network_settings_and_allowlist(api, admin):
    r = api.get("/network")
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["config"]["allowlist_enabled"] is False
    assert "detected" in data and data["detected"]["primary_ip"]

    bad = api.patch("/network", {"allowed_cidrs": ["not-a-cidr"]})
    assert bad.status_code == 422
    bad = api.patch("/network", {"lan_enabled": "yes"})
    assert bad.status_code == 422
    bad = api.patch("/network", {"server_url": "ftp://example"})
    assert bad.status_code == 422
    ok = api.patch("/network", {"lan_enabled": True, "allowlist_enabled": True,
                                "allowed_cidrs": ["10.0.0.0/8"],
                                "server_url": "http://10.0.0.5:9999"})
    assert ok.status_code == 200, ok.text
    assert ok.json()["allowlist"]["enabled"] is True
    assert "10.0.0.0/8" in ok.json()["allowlist"]["allowed_cidrs"]

    from nyx4r4 import network_settings
    assert network_settings.client_allowed("10.1.2.3") is True
    assert network_settings.client_allowed("192.168.1.9") is False
    assert network_settings.client_allowed("testclient") is True
    # With LAN access off, only loopback clients are allowed through the middleware.
    off = api.patch("/network", {"lan_enabled": False, "allowlist_enabled": False})
    assert off.status_code == 200, off.text
    assert network_settings.client_allowed("10.1.2.3") is False
    assert network_settings.client_allowed("127.0.0.1") is True
    assert network_settings.client_allowed("testclient") is True


def test_public_network_info(admin):
    raw = admin["client"]
    r = raw.get("/api/setup/network-info")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["product"] == "RAVXOR NYXARA"
    assert set(body["agent_platforms"]) == {"linux", "macos", "windows"}


def test_install_bundle_and_single_use_enrollment(api):
    r = api.post("/agents/install", {"platform": "linux", "hostname": "host-a", "mode": "static"})
    assert r.status_code == 200, r.text
    bundle = r.json()
    assert bundle["single_use"] is True and bundle["filename"].endswith(".sh")
    assert "HOSTNAME_TARGET=host-a" in bundle["script"] and re.search(r"MODE=['\"]?static['\"]?", bundle["script"])
    m = re.search(r"ENROLL_TOKEN=(?:'([^']+)'|(\S+))", bundle["script"])
    token = m.group(1) or m.group(2)

    wrong_host = api.raw().post("/api/agents/enroll", json={"token": token, "hostname": "host-b"})
    assert wrong_host.status_code == 401
    enrolled = api.raw().post("/api/agents/enroll", json={"token": token, "hostname": "host-a", "ip": "10.9.9.9"})
    assert enrolled.status_code == 200, enrolled.text
    body = enrolled.json()
    assert body["client_mode"] == "static"
    assert body["onboarding"]["posture"]
    again = api.raw().post("/api/agents/enroll", json={"token": token, "hostname": "host-a"})
    assert again.status_code == 401

    # Onboarding report is stored and can be listed.
    reports = api.get("/reports").json()["reports"]
    assert any(rep["kind"] == "host_onboarding" for rep in reports), reports


def test_windows_installer_and_public_script(api, admin):
    token_resp = api.post("/agents/enroll-token", {"mode": "dynamic", "ttl_seconds": 600}).json()
    token = token_resp["token"]
    r = admin["client"].post("/api/agent/install-script",
                             json={"platform": "windows", "token": token, "hostname": "WIN-WS1"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["filename"] == "Install-NYX4R4-Agent.ps1"
    assert "NYX4R4-Agent" in body["script"] and "WIN-WS1" in body["script"]
    bad = admin["client"].post("/api/agent/install-script", json={"platform": "beos", "token": token})
    assert bad.status_code == 422
    bad = admin["client"].post("/api/agent/install-script", json={"platform": "linux", "token": "bad token"})
    assert bad.status_code == 422


def test_static_token_rejects_host_change(api):
    tok = api.post("/agents/enroll-token", {"mode": "static", "hostname": "fixed-host"}).json()["token"]
    first = api.raw().post("/api/agents/enroll", json={"token": tok, "hostname": "fixed-host", "ip": "10.1.1.1"})
    assert first.status_code == 200, first.text
    # A token bound to another host name is rejected.
    tok2 = api.post("/agents/enroll-token", {"mode": "static", "hostname": "fixed-host-2"}).json()["token"]
    wrong = api.raw().post("/api/agents/enroll", json={"token": tok2, "hostname": "other-host", "ip": "10.1.1.1"})
    assert wrong.status_code == 401
    # Dynamic token accepts an IP change for the same host.
    dyn = api.post("/agents/enroll-token", {"mode": "dynamic", "hostname": "mover"}).json()["token"]
    r1 = api.raw().post("/api/agents/enroll", json={"token": dyn, "hostname": "mover", "ip": "10.1.1.2"})
    assert r1.status_code == 200 and r1.json()["client_mode"] == "dynamic"


def test_honeypot_public_route_and_simulation(api, admin):
    raw = admin["client"]
    resp = raw.get("/honeypot/hr/payroll-2026.xlsx")
    assert resp.status_code == 200
    assert "decoy" in resp.text.lower() or "payroll" in resp.text.lower()
    status = api.get("/honeypot").json()
    assert status["config"]["resolved_scenario"] == "generic"
    assert status["config"]["resolved_country"] == "Global"
    assert len(status["decoys"]) >= 6
    assert len(status["hits"]) >= 1
    sim = api.post("/honeypot/simulate", {"path": "finance/invoices.pdf"})
    assert sim.status_code == 200, sim.text
    assert sim.json().get("alert_id")
    alerts = api.get("/alerts?rule_prefix=nyx-1027").json()["alerts"]
    assert alerts


def test_network_flow_analysis(api):
    flows = [
        {"hostname": "ws-01", "src_ip": "10.0.0.5", "dst_ip": "45.33.32.156", "dst_port": 443,
         "bytes_out": 2200, "ts": f"2026-12-18T02:0{i}:00Z"} for i in range(5)
    ]
    flows += [
        {"hostname": "web-01", "src_ip": "10.0.0.6", "dst_ip": "93.184.216.34", "dst_port": 1000 + i,
         "bytes_out": 100, "ts": f"2026-12-18T02:05:{i:02d}Z"} for i in range(16)
    ]
    flows.append({"hostname": "db-01", "src_ip": "10.0.0.7", "dst_ip": "198.51.100.8", "dst_port": 53,
                  "domain": "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2.tunnel.example"})
    flows.append({"hostname": "db-01", "src_ip": "10.0.0.7", "dst_ip": "45.33.32.156", "dst_port": 8443,
                  "bytes_out": 60 * 1024 * 1024, "ts": "2026-12-18T02:06:00Z"})
    r = api.post("/network/flows", {"flows": flows})
    assert r.status_code == 200, r.text
    body = r.json()
    types = {f["type"] for f in body["findings"]}
    assert {"network_beacon", "network_port_scan", "network_dns_tunnel", "network_exfil"} <= types, types
    assert body["alerts"]
    bad = api.post("/network/flows", {"flows": "nope"})
    assert bad.status_code == 422


def test_dlp_host_policies(api):
    bad = api.put("/dlp/policies", {"host": "ws-01", "file_types": []})
    assert bad.status_code == 422
    bad = api.put("/dlp/policies", {"host": "bad host!", "file_types": [".pdf"]})
    assert bad.status_code == 422
    ok = api.put("/dlp/policies", {"host": "ws-01", "name": "Finance docs",
                                   "file_types": ["pdf", ".xlsx", "*.sql"], "action": "block"})
    assert ok.status_code == 200, ok.text
    summary = api.get("/dlp/summary").json()
    assert any(p["host"] == "ws-01" for p in summary["host_policies"])
    scan = api.post("/dlp/scan", {"text": "nothing sensitive here", "host": "ws-01", "filename": "report.pdf"})
    assert scan.status_code == 200, scan.text
    body = scan.json()
    assert body["host_policy"]["matched_file_type"] == ".pdf"
    assert body["host_policy"]["action_required"] == "block"
    assert any("file type .pdf" in f for f in body["findings"])
    removed = api.delete("/dlp/policies/ws-01")
    assert removed.status_code == 200
    assert not any(p["host"] == "ws-01" for p in removed.json()["policies"])


def test_threat_intel_airgap_defaults(api):
    data = api.get("/threat-intel/providers").json()
    assert data["airgap_mode"] is True
    assert all(p["enabled"] is False for p in data["providers"])
    blocked = api.post("/threat-intel/providers/urlhaus/sync", {})
    assert blocked.status_code == 409
    bad_url = api.patch("/threat-intel/providers", {
        "airgap_mode": False, "providers": {"urlhaus": {"enabled": True, "feed_url": "http://127.0.0.1/feed"}}})
    assert bad_url.status_code == 422
    saved = api.patch("/threat-intel/providers", {
        "airgap_mode": False, "providers": {"urlhaus": {"enabled": True, "feed_url": "https://example.com/feed.csv"}}})
    assert saved.status_code == 200, saved.text
    after = api.get("/threat-intel/providers").json()
    urlhaus = next(p for p in after["providers"] if p["id"] == "urlhaus")
    assert after["airgap_mode"] is False and urlhaus["enabled"] is True
    bad_id = api.patch("/threat-intel/providers", {"providers": {"unknown": {"enabled": True}}})
    assert bad_id.status_code == 422


def test_ai_hunt_and_playbook_generation(api):
    sim = api.post("/honeypot/simulate", {})
    assert sim.status_code == 200 and sim.json().get("alert_id"), sim.text
    alerts = api.get("/alerts").json()["alerts"]
    assert alerts, "expected at least one alert from the honeypot hit"
    hunt = api.post("/ai/hunt", {})
    assert hunt.status_code == 200, hunt.text
    hb = hunt.json()
    assert hb["content"] and "guardrail" in hb and hb["disclaimer"]
    gen = api.post("/playbooks/generate", {"alert_id": alerts[0]["id"], "save": False})
    assert gen.status_code == 200, gen.text
    gb = gen.json()
    assert gb["yaml"] and gb["key"] and gb["saved"] is False
    gen_bad = api.post("/playbooks/generate", {})
    assert gen_bad.status_code == 422


def test_take_action_on_alert(api):
    sim = api.post("/honeypot/simulate", {})
    assert sim.status_code == 200 and sim.json().get("alert_id"), sim.text
    alert = api.get("/alerts").json()["alerts"][0]
    r = api.post("/alerts/" + alert["id"] + "/take-action", {"action": "open_case"})
    assert r.status_code == 200, r.text
    assert r.json()["case_no"]
    r = api.post("/alerts/" + alert["id"] + "/take-action", {"action": "assign_to_me"})
    assert r.status_code == 200 and r.json()["detail"]
    bad = api.post("/alerts/" + alert["id"] + "/take-action", {"action": "shell"})
    assert bad.status_code == 422


def test_tenant_update_and_telemetry(api):
    tid = api.user["tenant_id"]
    r = api.patch("/tenants/" + tid, {"name": "RAVXOR SOC", "settings": {
        "cold_backup_dir": "/nonexistent-cold-dir", "backup_schedule": "Daily at 03:00",
        "ai_proactive_hunting": False}})
    assert r.status_code == 200, r.text
    st = api.get("/settings").json()
    assert st["tenant"]["name"] == "RAVXOR SOC"
    assert st["settings"]["cold_backup_dir"] == "/nonexistent-cold-dir"
    tel = api.get("/telemetry").json()
    assert tel["backups"]["cold"]["configured"] is True
    assert tel["backups"]["cold"]["status"] in ("missing", "configured")
    assert tel["resources"]["disk_percent"] >= 0
    assert "hot" in tel["backups"] and "cold" in tel["backups"]
    bad = api.patch("/tenants/" + tid, {"status": "suspended"})
    assert bad.status_code == 422
    bad = api.patch("/tenants/" + tid, {"name": "x"})
    assert bad.status_code == 422


def test_network_flow_malformed_numbers_do_not_500(api):
    bad = api.raw().post("/api/network/flows", content=b'{"hostname":"h","src_ip":"10.0.0.5",'
                         b'"dst_ip":"1.1.1.1","dst_port":NaN,"bytes_out":Infinity}',
                         headers={"Content-Type": "application/json", "X-CSRF-Token": api.csrf})
    assert bad.status_code in (200, 422), bad.text
    bad2 = api.post("/network/flows", {
        "hostname": "h", "src_ip": "10.0.0.5", "dst_ip": "1.1.1.1",
        "dst_port": "9" * 400, "bytes_out": "1e999"})
    assert bad2.status_code in (200, 422), bad2.text


def test_installer_rejects_bad_platform_without_creating_token(api):
    r = api.post("/agents/install", {"platform": "beos"})
    assert r.status_code == 422


def test_dlp_enabled_requires_real_bool(api):
    bad = api.put("/dlp/policies", {"host": "ws-02", "enabled": "false"})
    assert bad.status_code == 422
    ok = api.put("/dlp/policies", {"host": "ws-02", "enabled": False, "name": "Disabled policy",
                                   "file_types": [".pdf"]})
    assert ok.status_code == 200, ok.text
    policy = next(p for p in ok.json()["policies"] if p["host"] == "ws-02")
    assert policy["enabled"] is False


def test_tenant_settings_strict_validation(api):
    tid = api.user["tenant_id"]
    for bad_settings in (
        {"ueba_enabled": "yes"},
        {"ai_proactive_hunting": "false"},
        {"notifications": "not-an-object"},
        {"cold_backup_dir": "relative/path"},
        {"cold_backup_dir": "/tmp/../etc"},
    ):
        bad = api.patch("/tenants/" + tid, {"settings": bad_settings})
        assert bad.status_code == 422, (bad_settings, bad.status_code, bad.text)
    bad_type = api.patch("/tenants/" + tid, {"settings": "not-an-object"})
    assert bad_type.status_code == 422, bad_type.text
    ok = api.patch("/tenants/" + tid, {"settings": {
        "ueba_enabled": True, "ai_proactive_hunting": True, "notifications": {"email": False}}})
    assert ok.status_code == 200, ok.text
    st = api.get("/settings").json()["settings"]
    assert st["ueba_enabled"] is True and st["ai_proactive_hunting"] is True
    assert st["notifications"] == {"email": False}
    bad_admin = api.patch("/settings", {"ueba_enabled": "true"})
    assert bad_admin.status_code == 422
    bad_admin = api.patch("/settings", {"cold_backup_dir": "relative"})
    assert bad_admin.status_code == 422


def test_threat_intel_ssrf_guards_and_api_key_header(api, monkeypatch):
    from nyx4r4 import routes_v1

    for bad_url in ("http://169.254.169.254/latest/meta-data", "http://127.0.0.1/x",
                    "http://10.0.0.1/feed", "http://localhost/feed", "http://[::1]/feed"):
        try:
            routes_v1._safe_feed_url(bad_url)
        except ValueError:
            pass
        else:
            raise AssertionError(f"expected SSRF block for {bad_url}")

    def private_dns(host, *args, **kwargs):
        return [(2, 1, 6, "", ("10.0.0.5", 0))]

    monkeypatch.setattr(routes_v1.socket, "getaddrinfo", private_dns)
    try:
        routes_v1._resolve_public_host("internal.example.com")
    except ValueError:
        pass
    else:
        raise AssertionError("expected private DNS resolution to be blocked")

    handler = routes_v1._SafeRedirectHandler()
    try:
        handler.redirect_request(object(), None, 302, "Found", {}, "http://127.0.0.1/secret")
    except Exception as exc:
        assert "public" in str(exc) or "http" in str(exc).lower()
    else:
        raise AssertionError("expected private redirect to be blocked")

    monkeypatch.setattr(routes_v1, "_resolve_public_host", lambda host: None)
    captured = {}

    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self, *args):
            return b"ip,1.2.3.4\ndomain,evil.example\n"

    class FakeOpener:
        def open(self, req, timeout=None):
            captured["headers"] = dict(req.header_items())
            return FakeResponse()

    monkeypatch.setattr(routes_v1.urllib.request, "build_opener", lambda *a, **k: FakeOpener())
    saved = api.patch("/threat-intel/providers", {
        "airgap_mode": False,
        "providers": {"otx": {"enabled": True, "api_key": "otx-secret",
                             "feed_url": "https://example.com/feed.csv"}}})
    assert saved.status_code == 200, saved.text
    synced = api.post("/threat-intel/providers/otx/sync", {})
    assert synced.status_code == 200, synced.text
    assert captured["headers"].get("X-otx-api-key") == "otx-secret" or \
           captured["headers"].get("X-OTX-API-KEY") == "otx-secret"
    assert synced.json()["imported"] == 2


def test_honeypot_post_form_and_rate_limit(api, admin):
    from nyx4r4 import honeypot

    honeypot._RL_HITS.clear()
    raw = admin["client"]
    before = len(api.get("/honeypot").json()["hits"])
    resp = raw.post("/honeypot/hr/payroll-2026.xlsx",
                    content=b"user=admin&password=test123",
                    headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert resp.status_code == 200
    assert len(api.get("/honeypot").json()["hits"]) >= before
    assert honeypot.allow_hit("198.51.100.9", limit=2, window=60) is True
    assert honeypot.allow_hit("198.51.100.9", limit=2, window=60) is True
    assert honeypot.allow_hit("198.51.100.9", limit=2, window=60) is False


def test_ai_report_summary_uses_context():
    from nyx4r4 import ai_runtime, onboarding
    result = ai_runtime.run_task("report_summary", {"context": "Host WIN-01 posture is critical"})
    assert result["fallback"] is True
    assert "Host WIN-01 posture is critical" in result["content"]
    summary = onboarding.ai_triage_summary("tenant-test", {
        "hostname": "WIN-01", "posture": "critical", "markdown": "# Onboarding\nCritical finding"})
    assert summary["fallback"] is True
    assert "Critical finding" in summary["content"]


def test_report_table_sanitizes_cells():
    from nyx4r4 import reports
    table = reports._table([{"title": "bad|title\nINJECT\rX"}], ["title"])
    assert r"bad\|title INJECT X" in table
    assert "bad|title" not in table


def test_new_roles_and_reports(api):
    modes = api.get("/modes").json()["roles"]
    for role in ("soc_manager", "threat_hunter", "ir_lead", "compliance_officer",
                 "endpoint_admin", "network_analyst"):
        assert role in modes, role
    make_user(api, email="hunter@example.test", role="threat_hunter")
    bad = api.post("/users", {"email": "nobody@example.test", "username": "nobody", "role": "super_root"})
    assert bad.status_code == 422
    for kind in ("executive", "soc_shift", "host_onboarding", "network"):
        r = api.post("/reports", {"kind": kind, "format": "markdown"})
        assert r.status_code == 200, (kind, r.text)
        assert r.json()["content"]
