"""Tests for behavior analytics, maintenance, backups, sessions, exports, and intel import."""
from __future__ import annotations

import io
import json
import zipfile

from conftest import ingest, login_user, make_key, make_user


def _alert_rules(api) -> set[str]:
    return {a["rule_key"] for a in api.get("/alerts").json()["alerts"]}


# ------------------------------------------------------------------ UEBA
def test_ueba_new_source_ip(api):
    key = make_key(api)
    base = {"event_type": "auth_success", "data": {"hostname": "ws-1", "username": "alice"}}
    ingest(api, key, [{**base, "ts": "2026-12-01T10:00:00Z", "data": {**base["data"], "src_ip": "10.0.0.1"}}])
    ingest(api, key, [{**base, "ts": "2026-12-02T10:00:00Z", "data": {**base["data"], "src_ip": "10.0.0.2"}}])
    assert "ueba-new-source-ip" not in _alert_rules(api)
    r = ingest(api, key, [{**base, "ts": "2026-12-03T10:00:00Z", "data": {**base["data"], "src_ip": "203.0.113.50"}}])
    assert r["results"][0]["matches"] >= 1
    alerts = [a for a in api.get("/alerts").json()["alerts"] if a["rule_key"] == "ueba-new-source-ip"]
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["entity"]["user"] == "alice" and alert["entity"]["ip"] == "203.0.113.50"
    assert "new source address" in alert["explanation"] or "source" in alert["explanation"]
    detail = api.get("/alerts/" + alert["id"]).json()
    assert detail["risk_breakdown"]["inputs"]["level"] == "medium"


def test_ueba_off_hours_and_dormant(api):
    key = make_key(api)
    ingest(api, key, [{"event_type": "auth_success", "ts": "2026-12-03T02:15:00Z",
                       "data": {"hostname": "ws-2", "username": "bob", "src_ip": "10.0.0.9"}}])
    assert "ueba-off-hours-login" in _alert_rules(api)
    # Identity was auto-created; mark it dormant, then sign in again.
    ident = [i for i in api.get("/identities").json()["identities"] if i["username"] == "bob"][0]
    api.patch("/identities/" + ident["id"], {"status": "dormant"})
    ingest(api, key, [{"event_type": "auth_success", "ts": "2026-12-04T11:00:00Z",
                       "data": {"hostname": "ws-2", "username": "bob", "src_ip": "10.0.0.9"}}])
    alerts = [a for a in api.get("/alerts").json()["alerts"] if a["rule_key"] == "ueba-dormant-account"]
    assert alerts and alerts[0]["severity"] == "high"
    assert "dormant" in alerts[0]["explanation"]


def test_ueba_multi_host_fanout(api):
    key = make_key(api)
    events = [{"event_type": "auth_success", "ts": f"2026-12-05T12:0{i}:00Z",
               "data": {"hostname": f"host-{i}", "username": "carol", "src_ip": "10.0.0.7"}} for i in range(4)]
    ingest(api, key, events)
    alerts = [a for a in api.get("/alerts").json()["alerts"] if a["rule_key"] == "ueba-multi-host-activity"]
    assert alerts, "four hosts in fifteen minutes should raise the fan-out alert"
    assert "distinct hosts" in alerts[0]["explanation"]


def test_ueba_can_be_disabled_per_tenant(api):
    api.patch("/settings", {"ueba_enabled": False})
    key = make_key(api)
    ingest(api, key, [{"event_type": "auth_success", "ts": "2026-12-03T02:15:00Z",
                       "data": {"hostname": "ws-3", "username": "dave", "src_ip": "10.0.0.8"}}])
    assert "ueba-off-hours-login" not in _alert_rules(api)


# ------------------------------------------------------------------ maintenance
def test_maintenance_purges_old_events(api):
    key = make_key(api)
    ingest(api, key, [{"event_type": "process_start", "ts": "2001-01-01T00:00:00Z",
                       "data": {"hostname": "old-host", "process": "bash"}}])
    ingest(api, key, [{"event_type": "process_start", "data": {"hostname": "new-host", "process": "bash"}}])
    r = api.post("/maintenance/run", {})
    assert r.status_code == 200, r.text
    summary = r.json()["summary"]
    assert summary["events_purged"] >= 1
    events = api.get("/events?limit=50").json()["events"]
    hosts = [(e["normalized"].get("host") or {}).get("name") for e in events]
    assert "old-host" not in hosts and "new-host" in hosts
    audit = api.get("/audit?limit=20").json()["events"]
    assert any(e["action"] == "maintenance.run" for e in audit)


# ------------------------------------------------------------------ backups
def test_backup_create_list_download_and_rbac(api, admin):
    client = admin["client"]
    key = make_key(api)
    ingest(api, key, [{"event_type": "honeytoken_access", "data": {"hostname": "h", "path": "canary"}}])
    r = api.post("/backups", {})
    assert r.status_code == 200, r.text
    info = r.json()
    assert info["name"].startswith("nyx4r4-backup-") and info["sha256"] and info["size"] > 0
    listed = api.get("/backups").json()["backups"]
    assert any(b["name"] == info["name"] for b in listed)
    dl = api.raw().get("/api/backups/" + info["name"])
    assert dl.status_code == 200 and dl.headers["content-type"] == "application/zip"
    zf = zipfile.ZipFile(io.BytesIO(dl.content))
    names = set(zf.namelist())
    assert {"nyx4r4.db", "manifest.json", "secret.key"} <= names
    manifest = json.loads(zf.read("manifest.json"))
    assert manifest["version"] and "nyx4r4.db" in manifest["files"]
    assert api.raw().get("/api/backups/../../etc/passwd").status_code in (400, 404)
    # An analyst cannot create or download backups.
    user = make_user(api, email="backup-viewer@example.test", role="analyst")
    sess = login_user(client, user["email"], user["temp"])
    assert client.post("/api/backups", json={}, headers={"X-CSRF-Token": sess["csrf"]}).status_code == 403


# ------------------------------------------------------------------ sessions
def test_sessions_list_and_revoke(api, admin):
    client = admin["client"]
    sessions = api.get("/sessions").json()["sessions"]
    assert len(sessions) >= 1 and any(s["current"] for s in sessions)
    mine = [s for s in sessions if s["current"]][0]
    r = api.raw().delete("/api/sessions/" + mine["id"], headers={"X-CSRF-Token": admin["csrf"]})
    assert r.status_code == 200 and r.json()["current"] is True
    assert client.get("/api/auth/me").status_code == 401


# ------------------------------------------------------------------ CSV export
def test_csv_exports(api):
    key = make_key(api)
    ingest(api, key, [{"event_type": "honeytoken_access", "data": {"hostname": "h", "path": "canary"}}])
    alerts = api.get("/export/alerts.csv")
    assert alerts.status_code == 200 and alerts.headers["content-type"].startswith("text/csv")
    assert alerts.text.startswith("rule_key,title,severity")
    assert "nyx-1007" in alerts.text
    events = api.get("/export/events.csv")
    assert events.text.startswith("id,ts,source,event_type") and "honeytoken_access" in events.text
    cases = api.get("/export/cases.csv")
    assert cases.text.startswith("case_no,title,severity")
    audit = api.get("/export/audit.csv")
    assert audit.text.startswith("id,ts,actor,action") and "export.csv" in audit.text
    assert api.get("/export/nope.csv").status_code == 404
    logs = api.get("/audit?limit=20").json()["events"]
    assert sum(1 for e in logs if e["action"] == "export.csv") >= 3


# ------------------------------------------------------------------ intel import
def test_indicator_import_json_and_csv(api):
    payload = [
        {"ioc_type": "ip", "value": "198.51.100.23", "confidence": 0.9, "source": "feed-a", "tags": ["c2"]},
        {"type": "domain", "value": "evil.example", "confidence": 0.7},
        {"ioc_type": "badtype", "value": "x"},
        {"ioc_type": "ip", "value": ""},
    ]
    r = api.post("/indicators/import", {"format": "json", "content": json.dumps(payload), "source": "feed-a"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["imported"] == 2 and body["skipped"] == 2 and body["errors"]
    # Re-import skips duplicates.
    r = api.post("/indicators/import", {"format": "json", "content": json.dumps(payload[:2])})
    assert r.json()["imported"] == 0 and r.json()["skipped"] == 2
    csv_text = "ioc_type,value,confidence,expires_at\nip,198.51.100.23,0.8,\nsha256," + "a" * 64 + ",0.95,2030-01-01T00:00:00Z\n"
    r = api.post("/indicators/import", {"format": "csv", "content": csv_text, "source": "feed-b"})
    assert r.status_code == 200 and r.json()["imported"] == 1 and r.json()["skipped"] == 1
    values = {i["value"] for i in api.get("/indicators").json()["indicators"]}
    assert {"198.51.100.23", "evil.example", "a" * 64} <= values
    assert api.post("/indicators/import", {"format": "csv", "content": "nomatch\n1\n"}).status_code == 422
    assert api.post("/indicators/import", {"format": "json", "content": "{}"}).status_code == 422


# ------------------------------------------------------------------ misc endpoints
def test_head_requests_and_red_authorization_revoke(api, admin):
    client = admin["client"]
    assert client.head("/healthz").status_code == 200
    assert client.head("/").status_code == 200
    r = api.post("/red/authorizations", {"scope": "lab", "operator": "admin", "reference": "RT-1",
                                         "expires_at": "2030-01-01T00:00:00Z"})
    auth_id = r.json()["id"]
    assert api.patch("/red/authorizations/" + auth_id, {"status": "revoked"}).status_code == 200
    auths = api.get("/red/authorizations").json()["authorizations"]
    assert [a for a in auths if a["id"] == auth_id][0]["status"] == "revoked"


def test_stream_requires_authentication(ctx):
    client, _ = ctx
    r = client.get("/api/stream")
    assert r.status_code == 401


# ------------------------------------------------------------------ UEBA process checks
def test_ueba_rare_process_and_event_spike(api):
    key = make_key(api)
    warmup = [{"event_type": "process_start", "data": {"hostname": "rare-host", "process": "svchost.exe"}}
              for _ in range(35)]
    ingest(api, key, warmup)
    ingest(api, key, [{"event_type": "process_start",
                       "data": {"hostname": "rare-host", "process": "mimikatz.exe"}}])
    rules = _alert_rules(api)
    assert "ueba-rare-process" in rules
    burst = [{"event_type": "process_start", "data": {"hostname": "spike-host", "process": "worker.exe"}}
             for _ in range(200)]
    ingest(api, key, burst)
    assert "anomaly-event-spike" in _alert_rules(api)


# ------------------------------------------------------------------ tool artifact parsers
def test_parsers_unit():
    from nyx4r4.parsers import parse_artifact

    nmap_xml = """<?xml version="1.0"?><nmaprun><host><status state="up"/>\
<address addr="192.0.2.10" addrtype="ipv4"/><hostnames><hostname name="web-1"/></hostnames>\
<ports><port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.24"/></port>\
<port protocol="tcp" portid="3389"><state state="open"/><service name="ms-wbt-server"/></port>\
<port protocol="tcp" portid="22"><state state="closed"/></port></ports></host></nmaprun>"""
    events, _ = parse_artifact("nmap_xml", nmap_xml)
    assert len(events) == 2 and events[0]["data"]["port"] == 443 and events[0]["data"]["hostname"] == "web-1"

    tcpdump = "2026-12-01 10:00:00.123456 IP 10.0.0.5.51515 > 198.51.100.7.443: Flags [S], seq 1, win 64240"
    events, _ = parse_artifact("tcpdump", tcpdump)
    assert events[0]["data"]["src_ip"] == "10.0.0.5" and events[0]["data"]["dst_port"] == 443
    assert events[0]["data"]["flags"] == "S"

    zeek = ("#separator \\x09\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice"
            "\tduration\torig_bytes\tresp_bytes\tconn_state\n"
            "1764580800.0\tC1\t10.0.0.5\t51515\t198.51.100.7\t443\ttcp\thttps\t1.2\t100\t2000\tSF\n")
    events, _ = parse_artifact("zeek_conn", zeek)
    assert events[0]["data"]["dst_port"] == 443 and events[0]["data"]["bytes_in"] == 2000

    suricata = json.dumps({"timestamp": "2026-12-01T10:00:00Z", "event_type": "alert", "src_ip": "10.0.0.5",
                           "dest_ip": "198.51.100.7", "alert": {"signature": "ET SCAN", "severity": 1,
                                                                      "signature_id": 2000001}})
    events, _ = parse_artifact("suricata_eve", suricata)
    assert events[0]["severity"] == 8 and events[0]["data"]["ids"]["signature"] == "ET SCAN"

    ghidra = "FUNCTION sub_401000 @ 0x401000\nIMPORT WriteProcessMemory\nIMPORT VirtualAllocEx\nSTRING cmd.exe /c whoami"
    events, _ = parse_artifact("ghidra", ghidra, target="dropper.exe")
    symbols = {e["data"].get("symbol") for e in events}
    assert {"WriteProcessMemory", "VirtualAllocEx"} <= symbols
    assert any(e["event_type"] == "ghidra_artifact" for e in events)

    msf = "[*] Started reverse TCP handler on 10.0.0.5:4444\n[*] Sending stage (200262 bytes) to 10.0.0.9\n[*] Meterpreter session 1 opened"
    events, _ = parse_artifact("msf_log", msf)
    assert len(events) >= 3 and all(e["event_type"] == "exploit_attempt" for e in events)

    for bad in (("nope", "x"), ("nmap_xml", "<not xml"), ("nmap_xml", "")):
        try:
            parse_artifact(*bad)
        except ValueError:
            continue
        raise AssertionError(f"expected ValueError for {bad[0]}")


def test_artifact_import_endpoint(api):
    tools = api.get("/artifacts/tools").json()["tools"]
    assert {t["tool"] for t in tools} >= {"nmap_xml", "tcpdump", "suricata_eve", "ghidra", "msf_log"}
    assert all(t["executes"] is False for t in tools)
    nmap_xml = ("<nmaprun><host><status state='up'/><address addr='192.0.2.44' addrtype='ipv4'/>"
                "<ports><port protocol='tcp' portid='3389'><state state='open'/>"
                "<service name='ms-wbt-server'/></port></ports></host></nmaprun>")
    r = api.post("/artifacts/import", {"tool": "nmap_xml", "content": nmap_xml, "target": "rdp-1"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ingested"] == 1 and body["executes_tools"] is False and body["alert_ids"]
    alerts = api.get("/alerts").json()["alerts"]
    assert any(a["rule_key"] == "nyx-1019" for a in alerts)
    assert any(a["rule_key"] == "nyx-1019" and a["entity"].get("host") == "rdp-1" for a in alerts)

    suricata = json.dumps({"timestamp": "2026-12-01T10:00:00Z", "event_type": "alert", "src_ip": "10.0.0.5",
                           "dest_ip": "192.0.2.44", "alert": {"signature": "ET EXPLOIT", "severity": 1}})
    r = api.post("/artifacts/import", {"tool": "suricata_eve", "content": suricata})
    assert r.status_code == 200 and r.json()["alert_ids"]
    assert "nyx-1020" in _alert_rules(api)

    ghidra = "IMPORT CreateRemoteThread\nIMPORT WriteProcessMemory"
    r = api.post("/artifacts/import", {"tool": "ghidra", "content": ghidra, "target": "dropper.exe"})
    assert r.status_code == 200 and "nyx-1021" in _alert_rules(api)

    msf = "[*] Meterpreter session 1 opened (10.0.0.5:4444 -> 10.0.0.9:50123)"
    r = api.post("/artifacts/import", {"tool": "msf_log", "content": msf})
    assert r.status_code == 200 and "nyx-1022" in _alert_rules(api)

    assert api.post("/artifacts/import", {"tool": "nmap_xml", "content": "bad"}).status_code == 422
    assert api.post("/artifacts/import", {"tool": "nmap_xml", "content": 5}).status_code == 422


# ------------------------------------------------------------------ AI runtime
ALERT_FOR_AI = {"event_type": "honeytoken_access", "data": {"hostname": "ai-host", "path": "canary"}}


def test_ai_status_and_deterministic_fallback(api):
    key = make_key(api)
    ingest(api, key, [ALERT_FOR_AI])
    alert = api.get("/alerts").json()["alerts"][0]
    status = api.get("/ai/runtime").json()
    assert "reachable" in status and "endpoint" in status and status["configured_model"] is None
    r = api.post("/ai/assist", {"task": "explain_alert", "alert_id": alert["id"]})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["task"] == "explain_alert" and body["content"]
    assert "disclaimer" in body and "WHAT HAPPENED" in body["content"]
    assert body["fallback"] is True  # no model is configured in the test environment
    r = api.post("/ai/assist", {"task": "explain_alert", "alert_id": "missing"})
    assert r.status_code == 404
    r = api.post("/ai/assist", {"task": "nope"})
    assert r.status_code == 422


def test_ai_model_setting_and_rule_draft_fallback(api):
    r = api.post("/ai/runtime/model", {"model": "qwen2.5:3b-instruct"})
    assert r.status_code == 200 and r.json()["model"] == "qwen2.5:3b-instruct"
    assert api.get("/ai/runtime").json()["configured_model"] == "qwen2.5:3b-instruct"
    assert api.post("/ai/runtime/model", {"model": "bad model!"}).status_code == 422
    assert api.post("/ai/runtime/pull", {"model": "bad model!"}).status_code == 422
    r = api.post("/ai/assist", {"task": "draft_rule", "description": "Detect curl piping to bash"})
    assert r.status_code == 200
    from nyx4r4.detection import parse_rule
    rule = parse_rule(r.json()["content"])
    assert rule["key"].startswith("nyx-custom-") and rule["status"] == "draft"
    assert api.post("/ai/assist", {"task": "report_summary"}).status_code == 200
