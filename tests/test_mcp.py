"""Tests for the MCP (Model Context Protocol) server and its console helpers."""
from __future__ import annotations


from conftest import ingest, make_key


def rpc(client, key, method, params=None, request_id=1):
    payload = {"jsonrpc": "2.0", "id": request_id, "method": method}
    if params is not None:
        payload["params"] = params
    headers = {"Authorization": f"Bearer {key}"} if key else {}
    return client.post("/mcp", json=payload, headers=headers)


def call_tool(client, key, name, arguments=None):
    r = rpc(client, key, "tools/call", {"name": name, "arguments": arguments or {}})
    assert r.status_code == 200, r.text
    body = r.json()
    assert "result" in body, body
    return body["result"]


def mcp_key(api, *, write: bool = False) -> str:
    r = api.post("/mcp/token", {"name": "test-agent", "write": write})
    assert r.status_code == 200, r.text
    return r.json()["key"]


def test_mcp_requires_scoped_key(api, admin):
    client = admin["client"]
    r = rpc(client, None, "initialize", {"protocolVersion": "2025-06-18"})
    assert r.status_code == 401 and r.json()["error"]["code"] == -32001
    r = rpc(client, "nyx_bogus", "initialize", {"protocolVersion": "2025-06-18"})
    assert r.status_code == 401
    plain = make_key(api)  # ingest-only key
    r = rpc(client, plain, "initialize", {"protocolVersion": "2025-06-18"})
    assert r.status_code == 403 and "no MCP scope" in r.json()["error"]["message"]
    assert client.get("/mcp").status_code == 401


def test_mcp_initialize_and_tools_list(api, admin):
    client = admin["client"]
    key = mcp_key(api)
    r = rpc(client, key, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                        "clientInfo": {"name": "test", "version": "1"}})
    assert r.status_code == 200, r.text
    result = r.json()["result"]
    assert result["protocolVersion"] == "2025-06-18"
    assert result["serverInfo"]["name"] == "ravxor-nyx4r4"
    assert "tools" in result["capabilities"]
    # Old protocol revision is accepted and echoed.
    r = rpc(client, key, "initialize", {"protocolVersion": "2024-11-05"})
    assert r.json()["result"]["protocolVersion"] == "2024-11-05"
    # Unknown revision gets the latest one.
    r = rpc(client, key, "initialize", {"protocolVersion": "1999-01-01"})
    assert r.json()["result"]["protocolVersion"] == "2025-06-18"

    tools = rpc(client, key, "tools/list").json()["result"]["tools"]
    names = {t["name"] for t in tools}
    assert {"nyx4r4_health", "nyx4r4_stats", "nyx4r4_search_alerts", "nyx4r4_get_alert",
            "nyx4r4_list_rules", "nyx4r4_explain_alert", "nyx4r4_import_artifact"} <= names
    assert all(t["inputSchema"]["type"] == "object" for t in tools)
    assert all("scope" not in t for t in tools)
    # Ping and an unknown method.
    assert rpc(client, key, "ping").json()["result"] == {}
    err = rpc(client, key, "no/such/method").json()["error"]
    assert err["code"] == -32601


def test_mcp_notification_returns_202(api, admin):
    client = admin["client"]
    key = mcp_key(api)
    r = client.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                    headers={"Authorization": f"Bearer {key}"})
    assert r.status_code == 202 and not r.content
    assert client.post("/mcp", content=b"{not json", headers={"Authorization": f"Bearer {key}"}).status_code == 400
    assert client.post("/mcp", json=[], headers={"Authorization": f"Bearer {key}"}).status_code == 400
    for malformed in (b"[" * 1500 + b"]" * 1500, b'{"id":1e400}', br'{"id":"\ud800"}'):
        reply = client.post("/mcp", content=malformed, headers={"Authorization": f"Bearer {key}"})
        assert reply.status_code == 400 and reply.json()["error"]["code"] == -32700


def test_mcp_read_tools_and_audit(api, admin):
    client = admin["client"]
    ingest_key = make_key(api)
    ingest(api, ingest_key, [{"event_type": "honeytoken_access",
                              "data": {"hostname": "mcp-host", "path": "canary"}}])
    key = mcp_key(api)
    health = call_tool(client, key, "nyx4r4_health")
    assert health["isError"] is False
    assert health["structuredContent"]["status"] == "ok"

    stats = call_tool(client, key, "nyx4r4_stats")["structuredContent"]
    assert stats["events"] >= 1 and stats["alerts"] >= 1

    found = call_tool(client, key, "nyx4r4_search_alerts", {"query": "honeytoken", "limit": 5})["structuredContent"]
    assert found["count"] >= 1
    alert_id = found["alerts"][0]["id"]
    detail = call_tool(client, key, "nyx4r4_get_alert", {"alert_id": alert_id})["structuredContent"]
    assert detail["id"] == alert_id and detail["events"]
    missing = call_tool(client, key, "nyx4r4_get_alert", {"alert_id": "nope"})
    assert missing["isError"] is True

    rules = call_tool(client, key, "nyx4r4_list_rules", {"limit": 5})["structuredContent"]
    assert rules["count"] == 5 and rules["rules"][0]["rule_key"].startswith("nyx-")

    explain = call_tool(client, key, "nyx4r4_explain_alert", {"alert_id": alert_id})["structuredContent"]
    assert explain["content"] and "disclaimer" in explain

    parser_list = call_tool(client, key, "nyx4r4_list_artifact_tools")["structuredContent"]
    assert all(t["executes"] is False for t in parser_list["tools"])

    # The console helper shows the trail.
    calls = api.get("/mcp/calls").json()["calls"]
    assert len(calls) >= 6 and {c["agent_name"] for c in calls} == {"mcp:test-agent"}
    audit = api.get("/audit?limit=50").json()["events"]
    assert sum(1 for e in audit if e["action"] == "mcp.tool.call") >= 6
    info = api.get("/mcp/info").json()
    assert info["endpoint"] == "/mcp" and info["executes_tools"] is False


def test_mcp_scopes_read_and_write(api, admin):
    client = admin["client"]
    reader = mcp_key(api, write=False)
    writer = api.post("/mcp/token", {"name": "writer", "write": True}).json()["key"]
    nmap_xml = ("<nmaprun><host><status state='up'/><address addr='192.0.2.77' addrtype='ipv4'/>"
                "<ports><port protocol='tcp' portid='3389'><state state='open'/>"
                "<service name='ms-wbt-server'/></port></ports></host></nmaprun>")
    denied = rpc(client, reader, "tools/call", {"name": "nyx4r4_import_artifact",
                                               "arguments": {"tool": "nmap_xml", "content": nmap_xml}})
    assert denied.status_code == 200 and denied.json()["error"]["code"] == -32003
    # A read-only key also cannot call a read+write route; nothing was ingested.
    assert "nyx-1019" not in {a["rule_key"] for a in api.get("/alerts").json()["alerts"]}

    result = call_tool(client, writer, "nyx4r4_import_artifact",
                       {"tool": "nmap_xml", "content": nmap_xml, "target": "mcp-rdp"})
    assert result["isError"] is False
    content = result["structuredContent"]
    assert content["ingested"] == 1 and content["executes_tools"] is False and content["alert_ids"]
    rules = {a["rule_key"] for a in api.get("/alerts").json()["alerts"]}
    assert "nyx-1019" in rules

    err = call_tool(client, writer, "nyx4r4_import_artifact", {"tool": "nmap_xml", "content": "bad"})
    assert err["isError"] is True

    # Unknown tool is a protocol error, not a tool error.
    unknown = rpc(client, writer, "tools/call", {"name": "nyx4r4_shell", "arguments": {}})
    assert unknown.json()["error"]["code"] == -32602


def test_mcp_token_routes_and_rbac(api, admin):
    client = admin["client"]
    r = api.post("/mcp/token", {"name": "agent-x"})
    body = r.json()
    assert body["scopes"] == ["mcp:read"] and body["key"].startswith("nyx_")
    assert body["client_config"]["mcpServers"]["nyx4r4"]["args"][0].endswith("nyx4r4_mcp_stdio.py")
    tokens = api.get("/mcp/tokens").json()["tokens"]
    assert any(t["name"] in ("agent-x", "test-agent") for t in tokens)
    # GET /mcp describes the server when a key is sent.
    r = client.get("/mcp", headers={"Authorization": f"Bearer {body['key']}"})
    assert r.status_code == 200 and r.json()["protocols"][0] == "2025-06-18"

    from conftest import login_user, make_user
    user = make_user(api, email="mcp-viewer@example.test", role="read_only")
    sess = login_user(client, user["email"], user["temp"])
    assert client.post("/api/mcp/token", json={"name": "nope"},
                       headers={"X-CSRF-Token": sess["csrf"]}).status_code == 403
    assert client.get("/api/mcp/info").status_code == 200


def test_mcp_token_cli_and_backup_cli(api, admin, tmp_path):
    from nyx4r4.__main__ import main

    assert main(["mcp-token", "--name", "cli-agent", "--write"]) == 0
    assert main(["backup"]) == 0
    backups = api.get("/backups").json()["backups"]
    assert backups and backups[0]["name"].startswith("nyx4r4-backup-")
    assert main(["verify"]) == 0


def test_mcp_import_auto_detects(api, admin):
    client = admin["client"]
    key = mcp_key(api, write=True)
    nmap_xml = ("<nmaprun><host><status state='up'/><address addr='192.0.2.99' addrtype='ipv4'/>"
                "<ports><port protocol='tcp' portid='3389'><state state='open'/>"
                "<service name='ms-wbt-server'/></port></ports></host></nmaprun>")
    result = call_tool(client, key, "nyx4r4_import_artifact", {"content": nmap_xml})
    assert result["isError"] is False
    body = result["structuredContent"]
    assert body["tool"] == "nmap_xml" and body["detected_tool"] == "nmap_xml" and body["ingested"] == 1
    tools = call_tool(client, key, "nyx4r4_list_artifact_tools")["structuredContent"]
    assert tools["auto_detect"] is True and tools["tools"][0]["tool"] == "auto"


def test_mcp_key_cannot_use_ingest_endpoint(api, admin):
    client = admin["client"]
    mcp_only = mcp_key(api, write=True)
    event = {"events": [{"event_type": "process_start", "data": {"hostname": "scope-host"}}]}
    r = client.post("/api/ingest", json=event, headers={"X-API-Key": mcp_only})
    assert r.status_code == 403 and "ingest scope" in r.json()["detail"]
    ingest_key = make_key(api)
    assert client.post("/api/ingest", json=event, headers={"X-API-Key": ingest_key}).status_code == 200
    # The MCP key still works on /mcp.
    assert rpc(client, mcp_only, "ping").status_code == 200


def test_mcp_respects_shared_ingest_budget(api, admin, monkeypatch):
    from nyx4r4 import operations
    monkeypatch.setattr(operations, "utcnow", lambda: "2026-12-27T13:10:00Z")
    tenant = api.user["tenant_id"]
    assert api.patch("/tenants/" + tenant, {"settings": {"api_events_per_minute": 1}}).status_code == 200
    key = mcp_key(api, write=True)
    ingest(api, make_key(api), [{"message": "first"}])
    args = {"content": "Nmap scan report for web-1 (192.0.2.10)\n22/tcp open ssh OpenSSH 9.6\n"}
    result = call_tool(admin["client"], key, "nyx4r4_import_artifact", args)
    assert result["isError"] and "intake limit" in result["content"][0]["text"]
    monkeypatch.setattr(operations, "utcnow", lambda: "2026-12-27T13:11:00Z")
    result = call_tool(admin["client"], key, "nyx4r4_import_artifact", args)
    assert result["structuredContent"]["ingested"] == 1
    assert api.get("/overview").json()["stats"]["events"] == 2


def test_artifact_discovery_tracks_drop_scope(api, admin, monkeypatch):
    from nyx4r4.config import settings
    monkeypatch.setattr(settings, "scheduler_enabled", False)
    key = mcp_key(api)
    info = api.get("/artifacts/tools").json()
    assert info["tools"][0]["max_bytes"] == 2_000_000
    assert info["tools"][0]["drop_folder"] and "scheduler is off" in info["note"]
    monkeypatch.setattr(settings, "scheduler_enabled", True)
    assert "maintenance scheduler" in api.get("/artifacts/tools").json()["note"]
    assert api.post("/tenants", {"name": "Other", "slug": "other"}).status_code in (200, 201)
    tools = call_tool(admin["client"], key, "nyx4r4_list_artifact_tools")["structuredContent"]
    assert not tools["drop_folder"]
    for result in (tools, api.get("/artifacts/tools").json()):
        assert not result["tools"][0]["drop_folder"]
        assert "Shared drop folder disabled" in result["note"]


def test_mcp_bridge_tracks_installed_transport(api, capsys, monkeypatch):
    import json
    from nyx4r4.__main__ import main
    from nyx4r4.config import settings
    monkeypatch.setattr(settings, "host", "0.0.0.0")
    monkeypatch.setattr(settings, "port", 10443)
    monkeypatch.setattr(settings, "tls_cert", str(settings.data_dir / "certs" / "nyx4r4.crt"))
    template = api.get("/mcp/info").json()["client_config"]["stdio"]
    issued = api.post("/mcp/token", {"name": "desktop"}).json()
    assert main(["mcp-token", "--name", "terminal"]) == 0
    text = capsys.readouterr().out.split("Client config (stdio bridge):", 1)[1]
    for config in (template, issued["client_config"]["mcpServers"]["nyx4r4"],
                   json.loads(text)["mcpServers"]["nyx4r4"]):
        assert config["env"]["NYX4R4_URL"] == "https://127.0.0.1:10443"
        assert config["env"]["NYX4R4_CA_BUNDLE"] == settings.tls_cert
    monkeypatch.setattr(settings, "tls_cert", "")
    monkeypatch.setattr(settings, "host", "::1")
    env = api.get("/mcp/info").json()["client_config"]["stdio"]["env"]
    assert env["NYX4R4_URL"] == "http://[::1]:10443" and "NYX4R4_CA_BUNDLE" not in env


def test_mcp_token_audit_rollback(api, monkeypatch):
    import pytest
    from nyx4r4 import mcp
    assert api.post("/mcp/token", {"name": "one\ntwo"}).status_code == 422
    before = api.get("/mcp/tokens").json()["tokens"]

    def unavailable(*args, **kwargs):
        raise RuntimeError("audit unavailable")

    monkeypatch.setattr(mcp, "audit", unavailable)
    with pytest.raises(RuntimeError, match="audit unavailable"):
        mcp.issue_token(api.user["tenant_id"], "fixture", "unused", False)
    assert api.get("/mcp/tokens").json()["tokens"] == before
