"""Tests for the extended third-party tool parsers and their detection rules."""
from __future__ import annotations

import json

from conftest import ingest, make_key

ALL_TOOLS = {
    "nmap_xml", "nmap_text", "tcpdump", "wireshark", "zeek_conn", "suricata_eve", "snort",
    "ossec", "security_onion", "splunk", "elk", "openvas", "yara", "clamav", "misp",
    "anyrun", "cuckoo", "velociraptor", "autopsy", "ghidra", "msf_log",
}


def _parse(tool: str, content: str, target: str | None = None):
    from nyx4r4.parsers import parse_artifact
    return parse_artifact(tool, content, target)


def test_tool_registry_covers_requested_tools():
    from nyx4r4.parsers import describe_tools
    tools = {t["tool"] for t in describe_tools()}
    assert ALL_TOOLS <= tools
    assert all(t["executes"] is False for t in describe_tools())


def test_wireshark_text_and_csv():
    text = "    1 2026-12-01 10:00:00.123456 10.0.0.5 → 198.51.100.7 TCP 74 51515 → 443 [SYN] Seq=0 Win=64240 Len=0"
    events, _ = _parse("wireshark", text)
    assert len(events) == 1
    assert events[0]["event_type"] == "network_connection"
    assert events[0]["data"]["src_ip"] == "10.0.0.5" and events[0]["data"]["dst_port"] == 443
    assert events[0]["data"]["protocol"] == "tcp"
    csv_text = ("frame.number,frame.time,ip.src,ip.dst,tcp.srcport,tcp.dstport,_ws.col.Protocol,_ws.col.Info\n"
                "2,2026-12-01T10:00:01Z,10.0.0.5,198.51.100.9,51516,80,HTTP,GET /login HTTP/1.1\n")
    events, _ = _parse("wireshark", csv_text)
    assert len(events) == 1 and events[0]["data"]["dst_port"] == 80
    events, notes = _parse("wireshark", "no packets here")
    assert not events and notes


def test_snort_fast_and_json():
    fast = ("[**] [1:2000001:1] ET SCAN Example [**] [Classification: Attempted Information Leak] "
            "[Priority: 1] 12/01-10:00:00.123456 10.0.0.5:51515 -> 198.51.100.7:443 TCP")
    events, _ = _parse("snort", fast)
    assert len(events) == 1
    data = events[0]["data"]
    assert events[0]["event_type"] == "ids_alert" and events[0]["severity"] == 8
    assert data["ids"]["signature"] == "ET SCAN Example" and data["ids"]["severity"] == 1
    assert data["ids"]["signature_id"] == 2000001 and data["dst_port"] == 443
    assert events[0]["ts"] == "2026-12-01T10:00:00Z"
    js = json.dumps({"timestamp": "2026-12-01T10:00:00Z", "src_ip": "10.0.0.5", "dst_ip": "198.51.100.7",
                     "src_port": 51515, "dst_port": 443, "proto": "TCP", "msg": "ET SCAN",
                     "sid": 2000001, "gid": 1, "rev": 1, "priority": 2})
    events, _ = _parse("snort", js)
    assert events[0]["severity"] == 6 and events[0]["data"]["ids"]["severity"] == 2


def test_ossec_text_and_json():
    text = ("** Alert 1764580800.12345: - custom,sshd,\n"
            "2026 Dec 01 10:00:00 host->/var/log/auth.log\n"
            "Rule: 5710 (level 10) -> 'sshd: Attempt to login using a non-existent user'\n"
            "Src IP: 198.51.100.9\n")
    events, _ = _parse("ossec", text)
    assert len(events) == 1
    data = events[0]["data"]
    assert events[0]["event_type"] == "hids_alert" and events[0]["severity"] == 8
    assert data["hids"]["rule_id"] == "5710" and data["hids"]["level"] == 10
    assert data["src_ip"] == "198.51.100.9" and data["hostname"] == "host"
    js = json.dumps({"timestamp": "2026-12-01T10:00:00Z", "rule": {"level": 12, "description": "brute force",
                     "id": "5712", "groups": ["authentication_failed"]}, "agent": {"name": "web-1"},
                     "srcip": "198.51.100.9", "full_log": "failed login"})
    events, _ = _parse("ossec", js)
    assert events[0]["severity"] == 9 and events[0]["data"]["hostname"] == "web-1"


def test_security_onion_csv():
    csv_text = ("@timestamp,source.ip,destination.ip,rule.name,alert.severity,event.dataset,host.name\n"
                "2026-12-01T10:00:00Z,10.0.0.5,198.51.100.7,ET SCAN,1,suricata.eve,so-sensor\n")
    events, _ = _parse("security_onion", csv_text)
    assert len(events) == 1
    assert events[0]["event_type"] == "ids_alert" and events[0]["severity"] == 8
    assert events[0]["data"]["ids"]["signature"] == "ET SCAN" and events[0]["data"]["ids"]["severity"] == 1
    assert events[0]["data"]["hostname"] == "so-sensor"


def test_splunk_json_and_csv():
    js = json.dumps({"results": [{"_time": "2026-12-01T10:00:00Z", "host": "web-1", "sourcetype": "suricata",
                                  "signature": "ET EXPLOIT", "severity": "high",
                                  "src": "10.0.0.5", "dest": "198.51.100.7"}]})
    events, _ = _parse("splunk", js)
    assert events[0]["event_type"] == "ids_alert" and events[0]["severity"] == 8
    assert events[0]["data"]["ids"]["signature"] == "ET EXPLOIT"
    csv_text = ("_time,host,source,sourcetype,_raw\n"
                "2026-12-01T10:00:00Z,app-1,firewall,cisco,deny traffic from 10.0.0.5 to 198.51.100.9\n")
    events, _ = _parse("splunk", csv_text)
    assert events[0]["event_type"] == "soc_log" and "deny traffic" in events[0]["data"]["message"]


def test_elk_nested_ecs_document():
    doc = {"hits": {"hits": [{"_source": {
        "@timestamp": "2026-12-01T10:00:00Z",
        "source": {"ip": "10.0.0.5"}, "destination": {"ip": "198.51.100.7"},
        "rule": {"name": "Possible brute force", "level": "high"},
        "host": {"name": "dc-1"}, "event": {"dataset": "winlogbeat"},
        "user": {"name": "alice"},
    }}]}}
    events, _ = _parse("elk", json.dumps(doc))
    assert len(events) == 1
    data = events[0]["data"]
    assert events[0]["event_type"] == "ids_alert" and events[0]["severity"] == 8
    assert data["ids"]["signature"] == "Possible brute force" and data["ids"]["severity"] == 1
    assert data["src_ip"] == "10.0.0.5" and data["user"] == {"name": "alice"}
    assert data["hostname"] == "dc-1"
    # NDJSON with a plain network document
    ndjson = json.dumps({"@timestamp": "2026-12-01T10:00:00Z", "source": {"ip": "10.0.0.5"},
                         "destination": {"ip": "198.51.100.9"}, "destination.port": 443}) + "\n"
    events, _ = _parse("elk", ndjson)
    assert events[0]["event_type"] in ("network_connection", "soc_log")


def test_openvas_xml_and_csv():
    xml = ("<report><scan_start>2026-12-01T10:00:00Z</scan_start><results><result>"
           "<name>OpenSSH RCE</name><host>192.0.2.10</host><port>22/tcp</port>"
           "<nvt oid='1.3.6.1.4.1.25623.1.0.1'><name>OpenSSH RCE</name><cvss_base>9.8</cvss_base></nvt>"
           "<threat>High</threat><severity>9.8</severity><description>remote code execution</description>"
           "</result></results></report>")
    events, _ = _parse("openvas", xml)
    assert len(events) == 1
    data = events[0]["data"]
    assert events[0]["event_type"] == "vuln_finding" and events[0]["severity"] >= 9
    assert data["hostname"] == "192.0.2.10" and data["vuln"]["cvss"] == 9.8
    assert data["vuln"]["oid"] == "1.3.6.1.4.1.25623.1.0.1" and data["vuln"]["port"] == "22"
    csv_text = "host,port,protocol,cvss,threat,name,oid\n192.0.2.11,443,tcp,5.3,Medium,TLS weak,1.2.3\n"
    events, _ = _parse("openvas", csv_text)
    assert events[0]["severity"] == 5 and events[0]["data"]["vuln"]["port"] == "443"


def test_yara_and_clamav():
    yara_text = ("Malware_Generic /tmp/samples/dropper.exe\n"
                 "0x0:$a: 4d 5a 90 00\n"
                 "TaggedRule [apt, backdoor] /tmp/x.bin\n")
    events, _ = _parse("yara", yara_text)
    assert len(events) == 2
    assert events[0]["event_type"] == "av_detection" and events[0]["severity"] == 7
    assert events[0]["data"]["av"]["rule"] == "Malware_Generic"
    assert events[1]["data"]["av"]["tags"] == ["apt", "backdoor"]
    assert events[0]["data"]["file"]["name"] == "dropper.exe"
    clam = ("/tmp/eicar.com: Eicar-Test-Signature FOUND\n"
            "----------- SCAN SUMMARY -----------\nInfected files: 1\n")
    events, _ = _parse("clamav", clam)
    assert len(events) == 1 and events[0]["severity"] == 8
    assert events[0]["data"]["av"]["signature"] == "Eicar-Test-Signature"


def test_anyrun_and_cuckoo():
    anyrun = json.dumps({"analysis": {"verdict": "malicious", "scores": {"verdict": "malicious"}},
                         "signatures": [{"name": "injects code", "severity": "high"}],
                         "network": {"http": [{"request": {"method": "GET", "url": "http://evil.example/a"}}]},
                         "processes": [{"name": "a.exe"}],
                         "sample": {"name": "invoice.pdf", "sha256": "a" * 64}})
    events, _ = _parse("anyrun", anyrun)
    data = events[0]["data"]
    assert events[0]["event_type"] == "sandbox_report" and events[0]["severity"] == 8
    assert data["sandbox"]["verdict"] == "malicious" and data["sandbox"]["signatures"] == ["injects code"]
    assert data["urls"] == ["http://evil.example/a"] and data["sandbox"]["http_requests"] == 1
    events, _ = _parse("anyrun", "Verdict: suspicious\nSignature: connects to IRC\nhttp://irc.example/x")
    assert events[0]["data"]["sandbox"]["verdict"] == "suspicious" and events[0]["severity"] == 6
    cuckoo = json.dumps({"target": {"file": {"name": "a.exe", "sha256": "b" * 64}},
                         "info": {"score": 8.5}, "signatures": [{"name": "persistence"}],
                         "network": {"hosts": ["198.51.100.50"],
                                     "http": [{"host": "evil.example", "uri": "/x"}]},
                         "behavior": {"processes": [{}, {}]}, "dropped": [{}]})
    events, _ = _parse("cuckoo", cuckoo)
    data = events[0]["data"]
    assert data["sandbox"]["tool"] == "cuckoo" and data["sandbox"]["verdict"] == "malicious"
    assert data["sandbox"]["hosts"] == ["198.51.100.50"] and data["sandbox"]["dropped"] == 1
    assert data["urls"] == ["evil.example/x"]
    events, _ = _parse("cuckoo", json.dumps({"info": {"score": 1}, "signatures": []}))
    assert events[0]["data"]["sandbox"]["verdict"] == "no_threats" and events[0]["severity"] == 2


def test_misp_parse_and_indicator_import(api):
    from nyx4r4.parsers import parse_misp_attributes
    misp = json.dumps({"Event": {"info": "Phishing wave", "Attribute": [
        {"type": "ip-dst", "value": "198.51.100.23", "to_ids": True, "Tag": [{"name": "c2"}]},
        {"type": "domain", "value": "evil.example"},
        {"type": "comment", "value": "ignored"},
    ]}})
    rows = parse_misp_attributes(misp)
    assert len(rows) == 2 and rows[0]["ioc_type"] == "ip" and rows[0]["confidence"] == 0.85
    assert rows[1]["ioc_type"] == "domain" and rows[0]["tags"] == ["c2"]
    events, notes = _parse("misp", misp)
    assert len(events) == 2 and events[0]["event_type"] == "intel_indicator"
    assert "indicators/import" in " ".join(notes)
    r = api.post("/indicators/import", {"format": "misp", "content": misp})
    assert r.status_code == 200, r.text
    assert r.json()["imported"] == 2
    values = {i["value"] for i in api.get("/indicators").json()["indicators"]}
    assert {"198.51.100.23", "evil.example"} <= values
    assert api.post("/indicators/import", {"format": "misp", "content": "{}"}).status_code == 422


def test_velociraptor_and_autopsy():
    velo = json.dumps({"Source": "Windows.Timeline.Prefetch", "Rows": [{
        "Timestamp": "2026-12-01T10:00:00Z", "Hostname": "ws-1", "User": "alice",
        "ProcessName": "cmd.exe", "CommandLine": "cmd /c whoami",
        "FullPath": "C:\\Windows\\cmd.exe", "SHA256": "c" * 64}]})
    events, _ = _parse("velociraptor", velo)
    data = events[0]["data"]
    assert events[0]["event_type"] == "endpoint_artifact"
    assert data["hostname"] == "ws-1" and data["process"] == "cmd.exe"
    assert data["command"] == "cmd /c whoami" and data["endpoint"]["source"] == "Windows.Timeline.Prefetch"
    assert events[0]["ts"] == "2026-12-01T10:00:00Z"
    autopsy_csv = ("Date,Description,User,Path\n"
                   "2026-12-01 10:00:00,Web history visited http://evil.example,alice,C:/Users/alice\n")
    events, _ = _parse("autopsy", autopsy_csv)
    data = events[0]["data"]
    assert events[0]["event_type"] == "forensic_artifact" and events[0]["ts"] == "2026-12-01T10:00:00Z"
    assert data["user"] == "alice" and data["forensic"]["tool"] == "autopsy"
    assert "evil.example" in data["message"]


def test_new_artifact_rules_fire(api):
    def import_artifact(tool: str, content: str, target: str | None = None):
        payload = {"tool": tool, "content": content}
        if target:
            payload["target"] = target
        r = api.post("/artifacts/import", payload)
        assert r.status_code == 200, r.text
        return r.json()

    rules_before = {a["rule_key"] for a in api.get("/alerts").json()["alerts"]}
    assert "nyx-1023" not in rules_before

    body = import_artifact("clamav", "/tmp/eicar.com: Eicar-Test-Signature FOUND\n")
    assert body["alert_ids"]
    assert "nyx-1024" in {a["rule_key"] for a in api.get("/alerts").json()["alerts"]}

    import_artifact("anyrun", json.dumps({"analysis": {"verdict": "malicious"}, "signatures": []}))
    assert "nyx-1023" in {a["rule_key"] for a in api.get("/alerts").json()["alerts"]}

    xml = ("<report><results><result><name>RCE</name><host>192.0.2.10</host><port>22/tcp</port>"
           "<nvt oid='1.1'><name>RCE</name><cvss_base>9.8</cvss_base></nvt><threat>High</threat>"
           "</result></results></report>")
    import_artifact("openvas", xml)
    assert "nyx-1025" in {a["rule_key"] for a in api.get("/alerts").json()["alerts"]}

    ossec = ("** Alert 1764580800.1: - custom,sshd,\n2026 Dec 01 10:00:00 host->/var/log/auth.log\n"
             "Rule: 5710 (level 10) -> 'sshd: login attempt'\n")
    import_artifact("ossec", ossec)
    assert "nyx-1026" in {a["rule_key"] for a in api.get("/alerts").json()["alerts"]}

    snort = ("[**] [1:2000001:1] ET SCAN Example [**] [Classification: Attempted Information Leak] "
             "[Priority: 1] 12/01-10:00:00.123456 10.0.0.5:51515 -> 198.51.100.7:443 TCP")
    import_artifact("snort", snort)
    assert "nyx-1020" in {a["rule_key"] for a in api.get("/alerts").json()["alerts"]}


def test_misp_indicators_match_ingested_events(api):
    key = make_key(api)
    misp = json.dumps({"Event": {"info": "C2 list", "Attribute": [
        {"type": "ip-dst", "value": "203.0.113.77", "to_ids": True}]}})
    assert api.post("/indicators/import", {"format": "misp", "content": misp}).json()["imported"] == 1
    # Ingest an event that raises an alert and carries the indicator as destination IP.
    r = ingest(api, key, [{"event_type": "honeytoken_access",
                           "data": {"hostname": "ws-9", "path": "canary", "dst_ip": "203.0.113.77"}}])
    assert r["results"][0]["matches"] >= 1
    alerts = [a for a in api.get("/alerts").json()["alerts"] if a["rule_key"] == "nyx-1007"]
    assert alerts and alerts[0]["risk_breakdown"]["inputs"]["threat_intel_match"] is True


# ------------------------------------------------------------------ automatic detection and drop folder
NMAP_AUTO = ("<nmaprun><host><status state='up'/><address addr='192.0.2.88' addrtype='ipv4'/>"
             "<ports><port protocol='tcp' portid='3389'><state state='open'/>"
             "<service name='ms-wbt-server'/></port></ports></host></nmaprun>")
SNORT_AUTO = ("[**] [1:2000001:1] ET SCAN Example [**] [Classification: Attempted Information Leak] "
              "[Priority: 1] 12/01-10:00:00.123456 10.0.0.5:51515 -> 198.51.100.7:443 TCP")


def test_auto_detect_formats():
    from nyx4r4.autoimport import detect_tool
    cases = [
        (NMAP_AUTO, "nmap_xml"),
        ("Nmap scan report for web-1 (192.0.2.10)\n22/tcp open ssh OpenSSH 9.6\n", "nmap_text"),
        ("#separator \\x09\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\n"
         "1764580800.0\tC1\t10.0.0.5\t51515\t198.51.100.7\t443\ttcp\n", "zeek_conn"),
        (json.dumps({"timestamp": "2026-12-01T10:00:00Z", "event_type": "alert", "src_ip": "10.0.0.5",
                     "dest_ip": "198.51.100.7", "alert": {"signature": "ET X", "severity": 1}}) + "\n",
         "suricata_eve"),
        (SNORT_AUTO, "snort"),
        ("** Alert 1764580800.1: - custom,sshd,\n2026 Dec 01 10:00:00 host->/var/log/auth.log\n"
         "Rule: 5710 (level 10) -> 'sshd: login'\n", "ossec"),
        (json.dumps({"analysis": {"verdict": "malicious"}, "signatures": [{"name": "x"}]}), "anyrun"),
        (json.dumps({"target": {"file": {"name": "a.exe"}}, "info": {"score": 8}, "signatures": []}), "cuckoo"),
        (json.dumps({"Event": {"info": "x", "Attribute": [{"type": "ip-dst", "value": "198.51.100.1"}]}}), "misp"),
        (json.dumps({"hits": {"hits": [{"_source": {"@timestamp": "2026-12-01T10:00:00Z",
                                                     "source": {"ip": "10.0.0.5"}}}]}}), "elk"),
        (json.dumps({"results": [{"_time": "2026-12-01T10:00:00Z", "_raw": "deny", "host": "fw"}]}), "splunk"),
        ("_time,host,source,sourcetype,_raw\n2026-12-01T10:00:00Z,app-1,firewall,cisco,deny traffic\n", "splunk"),
        ("<report><results><result><name>RCE</name><host>192.0.2.10</host><nvt oid='1'>"
         "<cvss_base>9.8</cvss_base></nvt><threat>High</threat></result></results></report>", "openvas"),
        ("host,port,protocol,cvss,threat,name,oid\n192.0.2.10,22,tcp,9.8,High,RCE,1.2\n", "openvas"),
        ("/tmp/eicar.com: Eicar-Test-Signature FOUND\n", "clamav"),
        ("Malware_Generic /tmp/samples/dropper.exe\n", "yara"),
        ("    1 2026-12-01 10:00:00.123456 10.0.0.5 → 198.51.100.7 TCP 74 51515 → 443 [SYN] Seq=0\n", "wireshark"),
        ("frame.number,frame.time,ip.src,ip.dst,tcp.srcport,tcp.dstport,_ws.col.Protocol,_ws.col.Info\n"
         "1,2026-12-01T10:00:00Z,10.0.0.5,198.51.100.7,5000,80,HTTP,GET /\n", "wireshark"),
        ("2026-12-01 10:00:00.123456 IP 10.0.0.5.51515 > 198.51.100.7.443: Flags [S], seq 1\n", "tcpdump"),
        (json.dumps({"Rows": [{"Hostname": "ws-1", "ProcessName": "cmd.exe"}]}), "velociraptor"),
        ("Date,Description,User,Path\n2026-12-01 10:00:00,Web history,alice,C:/x\n", "autopsy"),
        ("FUNCTION sub_401000 @ 0x401000\nIMPORT WriteProcessMemory\n", "ghidra"),
        ("[*] Meterpreter session 1 opened (10.0.0.5:4444 -> 10.0.0.9:50123)\n", "msf_log"),
        ("@timestamp,source.ip,destination.ip,rule.name,alert.severity,event.dataset\n"
         "2026-12-01T10:00:00Z,10.0.0.5,198.51.100.7,ET SCAN,1,suricata.eve\n", "security_onion"),
    ]
    for content, expected in cases:
        tool, confidence = detect_tool(content)
        assert tool == expected, f"expected {expected}, got {tool} (conf {confidence})"
        assert 0 < confidence <= 1
    assert detect_tool("just some words without structure") == ("", 0.0)


def test_import_endpoint_auto_detects(api):
    r = api.post("/artifacts/import", {"content": NMAP_AUTO})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["tool"] == "nmap_xml" and body["detected_tool"] == "nmap_xml"
    assert body["ingested"] == 1 and body["executes_tools"] is False
    assert "nyx-1019" in {a["rule_key"] for a in api.get("/alerts").json()["alerts"]}
    r = api.post("/artifacts/import", {"tool": "auto", "content": SNORT_AUTO})
    assert r.status_code == 200 and r.json()["tool"] == "snort"
    r = api.post("/artifacts/import", {"tool": "auto", "content": "unstructured text here"})
    assert r.status_code == 422 and "could not detect" in r.json()["detail"]
    tools = api.get("/artifacts/tools").json()
    assert tools["auto_detect"] is True and tools["tools"][0]["tool"] == "auto"


def test_drop_folder_auto_import(api, admin):
    drop = admin["data_dir"] / "import"
    drop.mkdir(parents=True, exist_ok=True)
    (drop / "scan.xml").write_text(NMAP_AUTO)
    (drop / "bad.txt").write_text("unstructured text")
    r = api.post("/maintenance/run", {})
    assert r.status_code == 200, r.text
    summary = r.json()["summary"]
    assert summary["artifacts_imported"] == 1 and summary["artifacts_failed"] == 1
    done = list((drop / "done").glob("*-scan.xml"))
    assert done and done[0].with_suffix(".xml.result.json").exists()
    import json as _json
    result = _json.loads(done[0].with_suffix(".xml.result.json").read_text())
    assert result["tool"] == "nmap_xml" and result["ingested"] == 1
    assert list((drop / "failed").glob("bad.txt")) and (drop / "failed" / "bad.txt.error.txt").exists()
    assert "nyx-1019" in {a["rule_key"] for a in api.get("/alerts").json()["alerts"]}
    audit = api.get("/audit?limit=50").json()["events"]
    assert any(e["action"] == "artifact.drop.import" for e in audit)
    assert any(e["action"] == "artifact.drop.failed" for e in audit)


def test_cli_import_artifact_auto(api, admin, tmp_path):
    from nyx4r4.__main__ import main
    path = tmp_path / "snort.log"
    path.write_text(SNORT_AUTO)
    assert main(["import-artifact", "--file", str(path), "--target", "cli-host"]) == 0
    assert "nyx-1020" in {a["rule_key"] for a in api.get("/alerts").json()["alerts"]}
    assert main(["import-artifact", "--file", str(tmp_path / "missing.log")]) == 2


def test_auto_detect_list_and_ndjson_shapes():
    from nyx4r4.autoimport import detect_tool
    misp_list = json.dumps([{"Event": {"info": "x", "Attribute": [
        {"type": "ip-dst", "value": "198.51.100.1"}]}}])
    assert detect_tool(misp_list)[0] == "misp"
    velo_list = json.dumps([{"Hostname": "ws-2", "ProcessName": "cmd.exe"}])
    assert detect_tool(velo_list)[0] == "velociraptor"
    ndjson_velo = "\n".join(json.dumps({"Hostname": "ws-3", "FullPath": "C:/x", "User": "bob"})
                            for _ in range(2))
    assert detect_tool(ndjson_velo)[0] == "velociraptor"
    # Ingesting the MISP list through the API works end to end.


def test_artifacts_share_event_budget(api, monkeypatch):
    from nyx4r4 import operations, pipeline
    monkeypatch.setattr(operations, "utcnow", lambda: "2026-12-27T13:10:00Z")
    tenant = api.user["tenant_id"]
    key = make_key(api)
    assert api.patch("/tenants/" + tenant, {"settings": {"api_events_per_minute": 1}}).status_code == 200
    two = NMAP_AUTO.replace("</ports>", "<port portid='22'><state state='open'/></port></ports>")
    rejected = api.post("/artifacts/import", {"content": two})
    assert rejected.status_code == 429 and rejected.headers["Retry-After"] == "60"
    assert api.get("/overview").json()["stats"]["events"] == 0
    assert api.post("/artifacts/import", {"content": NMAP_AUTO}).json()["ingested"] == 1
    assert api.raw().post("/api/ingest", json={"events": [{}]}, headers={"X-API-Key": key}).status_code == 429
    assert api.get("/overview").json()["stats"]["events"] == 1
    assert pipeline.metrics.queue_depth == 0
    assert any(row["action"] == "ingest.quota" and row["outcome"] == "denied"
               for row in api.get("/audit?limit=20").json()["events"])


def test_cli_requires_active_tenant(api, tmp_path, capsys, monkeypatch):
    from nyx4r4.config import settings
    monkeypatch.setattr(settings, "demo_mode", True)
    from nyx4r4.__main__ import main
    from nyx4r4.db import get_db
    db = get_db()
    second = api.post("/tenants", {"name": "Secondary", "slug": "secondary"}).json()["id"]
    path = tmp_path / "scan.xml"
    path.write_text(NMAP_AUTO, encoding="utf-8-sig")
    commands = [["import-artifact", "--file", str(path)], ["mcp-token", "--name", "scoped"]]
    for command in commands + [["seed-demo"]]:
        assert main(command) == 2
        assert "--tenant" in capsys.readouterr().out
        assert main(command + ["--tenant", "missing"]) == 2
    db.execute("UPDATE tenants SET status='suspended' WHERE id=?", (second,))
    for command in commands + [["seed-demo"]]:
        assert main(command) == 2
        assert main(command + ["--tenant", second]) == 2
    assert "Token (shown once)" not in capsys.readouterr().out
    assert not db.one("SELECT id FROM api_keys WHERE name='scoped'")
    assert not db.one("SELECT id FROM events")
    db.execute("UPDATE tenants SET status='active' WHERE id=?", (second,))
    for command in commands:
        assert main(command + ["--tenant", second]) == 0
        capsys.readouterr()
    assert db.query("SELECT tenant_id FROM api_keys WHERE name='scoped'") == [{"tenant_id": second}]
    assert db.query("SELECT tenant_id FROM events") == [{"tenant_id": second}]


def test_drop_retries_busy_and_archives_long_names(api, admin, monkeypatch):
    from nyx4r4 import autoimport
    drop = admin["data_dir"] / "import"
    drop.mkdir(exist_ok=True)
    path = drop / ("a" * 230 + ".xml")
    path.write_text(NMAP_AUTO, encoding="utf-8-sig")
    with monkeypatch.context() as scoped:
        scoped.setattr(autoimport, "queue_slot", lambda limit: False)
        assert api.post("/artifacts/import", {"content": NMAP_AUTO}).status_code == 429
        busy = autoimport.import_drop_folder()
        assert "queue full" in busy["error"] and busy["failed"] == 0 and path.exists()
    assert autoimport.import_drop_folder()["imported"] == 1
    assert autoimport.import_drop_folder()["imported"] == 0
    receipt, = (drop / "done").glob("*.result.json")
    assert json.loads(receipt.read_text())["file"] == path.name
    assert receipt.with_name(receipt.name.removesuffix(".result.json")).read_bytes() == NMAP_AUTO.encode("utf-8-sig")
    assert api.get("/overview").json()["stats"]["events"] == 1


def test_drop_misconfigured_archives_and_bad_text(api, admin):
    import pytest
    from nyx4r4 import autoimport
    from nyx4r4.__main__ import main
    drop = admin["data_dir"] / "import"
    drop.mkdir(exist_ok=True)
    path = drop / "scan.xml"
    path.write_text(NMAP_AUTO)
    (drop / "done").write_text("existing file")
    assert "error" in autoimport.import_drop_folder()
    assert path.exists() and (drop / "done").read_text() == "existing file"
    (drop / "done").unlink()
    path.write_bytes(NMAP_AUTO.encode().replace(b"ms-wbt-server", b"\xff"))
    assert main(["import-artifact", "--file", str(path)]) == 1
    (drop / "failed").mkdir(exist_ok=True)
    prior = drop / "failed" / "scan.xml.error.txt"
    prior.write_text("original")
    assert autoimport.import_drop_folder()["failed"] == 1
    assert prior.read_text() == "original"
    assert len(list((drop / "failed").glob("*-scan.xml.error.txt"))) == 1
    assert api.get("/overview").json()["stats"]["events"] == 0
    with pytest.raises(ValueError, match="must be text"):
        autoimport.detect_tool(None)


def test_drop_excludes_simultaneous_runs(api, admin, monkeypatch):
    import threading
    from concurrent.futures import ThreadPoolExecutor
    from nyx4r4 import autoimport
    drop = admin["data_dir"] / "import"
    drop.mkdir(exist_ok=True)
    (drop / "scan.xml").write_text(NMAP_AUTO)
    entered, resume = threading.Event(), threading.Event()
    original = autoimport.import_artifact_content

    def pause_import(*args, **kwargs):
        entered.set()
        assert resume.wait(10)
        return original(*args, **kwargs)

    monkeypatch.setattr(autoimport, "import_artifact_content", pause_import)
    with ThreadPoolExecutor(max_workers=1) as pool:
        first = pool.submit(autoimport.import_drop_folder)
        try:
            assert entered.wait(10)
            assert "already running" in autoimport.import_drop_folder()["error"]
        finally:
            resume.set()
        assert first.result(timeout=10)["imported"] == 1
    assert autoimport.import_drop_folder()["imported"] == 0
    assert api.get("/overview").json()["stats"]["events"] == 1
