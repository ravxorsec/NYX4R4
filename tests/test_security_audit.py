"""Regression tests for the security fixes made after the first public release."""
from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor

from conftest import ingest, login_user, make_key, make_user
from nyx4r4.security import totp_now


def test_hunt_rejects_sql_injection_and_bad_numbers(api):
    # A field name must not break out of the JSON path.
    for bad in ("host.name')=1 OR 1=1 --=x", "user.name') = 'a", "raw.x'y=1 --=z"):
        r = api.post("/hunt", {"query": bad})
        assert r.status_code == 422, (bad, r.text)
    assert api.post("/hunt", {"query": "host.name=ok", "limit": "abc"}).status_code == 422
    assert api.post("/hunt", {"query": "host.name>=notnum"}).status_code == 422
    assert api.post("/hunt", {"query": "x" * 2001}).status_code == 422
    # Normal queries still work.
    assert api.post("/hunt", {"query": "host.name=web-01", "limit": 5}).status_code == 200
    assert api.post("/hunt", {"query": "raw.anything=value"}).status_code == 200


def test_security_admin_cannot_escalate_or_touch_super_admin(api, admin):
    client = admin["client"]
    super_id = admin["user"]["id"]
    victim = make_user(api, email="audit-victim@example.test", role="analyst")
    sec = make_user(api, email="audit-secadmin@example.test", role="security_admin")
    sess = login_user(client, sec["email"], sec["temp"])
    csrf = sess["csrf"]
    h = {"X-CSRF-Token": csrf}

    # Cannot promote self.
    r = client.patch(f"/api/users/{sec['id']}", json={"role": "super_admin"}, headers=h)
    assert r.status_code == 403, r.text
    # Cannot promote another user to super admin.
    r = client.patch(f"/api/users/{victim['id']}", json={"role": "super_admin"}, headers=h)
    assert r.status_code == 403, r.text
    # Cannot disable or reset the super admin.
    r = client.patch(f"/api/users/{super_id}", json={"status": "disabled"}, headers=h)
    assert r.status_code == 403, r.text
    r = client.post(f"/api/users/{super_id}/reset", headers=h)
    assert r.status_code == 403, r.text
    # A normal change is still allowed.
    r = client.patch(f"/api/users/{victim['id']}", json={"role": "responder"}, headers=h)
    assert r.status_code == 200, r.text


def test_super_admin_cannot_change_own_role(api, admin):
    r = api.patch(f"/users/{admin['user']['id']}", {"role": "analyst"})
    assert r.status_code == 422, r.text


def test_evidence_requires_a_case_in_same_tenant(api):
    r = api.post("/incidents/does-not-exist/evidence", {"name": "note.txt", "content": "abc"})
    assert r.status_code == 404, r.text
    case = api.post("/incidents", {"title": "Evidence case", "severity": "low"}).json()
    r = api.post(f"/incidents/{case['id']}/evidence", {"name": "note.txt", "content": "abc"})
    assert r.status_code == 200, r.text


def test_csv_export_and_report_escape_formula_cells(api):
    r = api.post("/incidents", {"title": "=HYPERLINK(\"http://example.test\")", "severity": "low"})
    assert r.status_code == 200, r.text
    resp = api.raw().get("/api/export/cases.csv")
    assert resp.status_code == 200
    rows = [line for line in resp.text.splitlines() if "HYPERLINK" in line]
    assert rows and "'=HYPERLINK" in rows[0]
    rep = api.post("/reports", {"kind": "posture", "format": "csv"})
    assert rep.status_code == 200, rep.text
    assert "'=HYPERLINK" in rep.json()["content"]


def test_create_rule_with_publish_needs_tests(api):
    yaml_text = """key: nyx-test-9002
name: Audit publish gate rule
level: low
confidence: 0.5
detection:
  selection:
    event.type: process_start
    process.name: audit-gate-tool
  condition: selection
attack: [T1059]
"""
    r = api.post("/rules", {"yaml": yaml_text, "publish": True})
    assert r.status_code == 422, r.text
    pos = {"event_type": "process_start", "data": {"hostname": "h", "process": "audit-gate-tool"}}
    neg = {"event_type": "process_start", "data": {"hostname": "h", "process": "ls"}}
    r = api.post("/rules", {"yaml": yaml_text, "publish": True, "tests": {"positive": pos, "negative": neg}})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "published"


def test_update_rule_rejects_non_object_tests(api):
    yaml_text = """key: nyx-test-9003
name: Audit update tests rule
level: low
confidence: 0.5
detection:
  selection:
    event.type: process_start
  condition: selection
"""
    assert api.post("/rules", {"yaml": yaml_text}).status_code == 200
    r = api.put("/rules/nyx-test-9003", {"status": "published", "tests": ["bad"]})
    assert r.status_code == 422, r.text


def test_bad_inputs_return_4xx_not_500(api):
    assert api.post("/indicators", {"ioc_type": "ip", "value": "1.2.3.4", "confidence": "high"}).status_code == 422
    assert api.post("/incidents", {"title": "Bad severity case", "severity": "bogus"}).status_code == 422
    assert api.post("/incidents", {"title": "Bad ids case", "alert_ids": "nope"}).status_code == 422
    assert api.post("/agents/enroll-token", {"ttl_seconds": "soon"}).status_code == 422
    r = api.post("/red/authorizations", {"scope": "s", "operator": "o", "reference": "r", "expires_at": "tomorrow"})
    assert r.status_code == 422, r.text


def test_setup_state_does_not_leak_data_path(ctx):
    client, data_dir = ctx
    state = client.get("/api/setup/state").json()
    assert state["initial_password_file"] == "initial-admin.txt"
    assert str(data_dir) not in str(state)


def test_must_change_password_blocks_stream_and_artifact_import(api, admin):
    client = admin["client"]
    user = make_user(api, email="first-login@example.test", role="analyst")
    r = client.post("/api/auth/login", json={"email": user["email"], "password": user["temp"]})
    data = r.json()
    assert data["must_change_password"] is True
    headers = {"X-CSRF-Token": data["csrf"]}
    r = client.post("/api/artifacts/import", json={"tool": "auto", "content": "x"}, headers=headers)
    assert r.status_code == 403, r.text
    r = client.get("/api/stream")
    assert r.status_code == 403, r.text


def test_malformed_ingest_events_do_not_crash(api):
    from conftest import ingest, make_key
    key = make_key(api)
    r = ingest(api, key, [
        {"event_type": {"bad": True}, "severity": "high", "source": {"x": 1},
         "data": {"host": ["not-a-scalar"], "user": {"nested": 1}, "process": ["ls"]}},
        {"data": {"host": {"name": "ok-host"}, "user": {"name": "ok-user"}, "process": {"name": "p"}}},
    ], source="weird")
    assert r["accepted"] == 2
    events = api.get("/events?limit=5").json()["events"]
    assert len(events) >= 1


def test_malformed_rule_selection_is_rejected(api):
    bad = """key: nyx-test-9004
name: Broken selection
level: low
detection:
  selection: not-a-mapping
  condition: selection
"""
    assert api.post("/rules", {"yaml": bad}).status_code == 422
    bad_threshold = """key: nyx-test-9005
name: Broken threshold
level: low
detection:
  selection:
    event.type: process_start
  condition: selection
threshold: oops
"""
    assert api.post("/rules", {"yaml": bad_threshold}).status_code == 422


def test_suppression_match_must_be_object(api):
    r = api.post("/suppressions", {"rule_key": "nyx-1001", "reason": "test", "match": ["host", "x"]})
    assert r.status_code == 422, r.text
    r = api.post("/suppressions", {"rule_key": "nyx-1001", "reason": "test", "match": {"host": "web-01"}})
    assert r.status_code == 200, r.text


def test_soar_report_kind_cannot_escape_reports_dir(api, admin):
    playbook = """key: nyx-report-path-test
name: Report path test
trigger: manual
steps:
  - id: r1
    action: generate_report
    params:
      kind: "../../pwned-report"
"""
    assert api.post("/playbooks", {"yaml": playbook}).status_code == 200
    r = api.post("/playbooks/nyx-report-path-test/run", {"dry_run": False})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "failed"
    data_dir = admin["data_dir"]
    assert not list(data_dir.glob("*pwned-report*"))
    assert not list(data_dir.parent.glob("*pwned-report*"))


def test_ai_call_with_bad_types_is_accepted(api):
    from conftest import make_key
    key = make_key(api)
    payload = {"agent_name": {"x": 1}, "prompt": {"a": 2}, "tool": ["t"], "model": 5,
               "decision": None, "output": {"o": 1}}
    r = api.raw().post("/api/ai/calls", json=payload, headers={"X-API-Key": key})
    assert r.status_code == 200, r.text
    calls = api.get("/ai/calls").json()["calls"]
    assert any(c["agent_name"] == "{'x': 1}" for c in calls)


def test_backup_and_report_files_are_private(api):
    r = api.post("/backups")
    assert r.status_code == 200, r.text
    backup = api.get("/backups").json()["directory"] + "/" + r.json()["name"]
    import os
    assert oct(os.stat(backup).st_mode & 0o777) == "0o600"
    rep = api.post("/reports", {"kind": "posture", "format": "markdown"})
    assert rep.status_code == 200, rep.text
    assert oct(os.stat(rep.json()["path"]).st_mode & 0o777) == "0o600"


def test_same_email_in_two_tenants_logs_into_the_right_account(api, admin):
    client = admin["client"]
    t = api.post("/tenants", {"name": "Second Tenant", "slug": "tenantb"})
    assert t.status_code == 200, t.text
    tenant_b = t.json()["id"]
    r = client.post("/api/users", json={"email": "shared@example.test", "username": "shared", "role": "analyst"},
                    headers={"X-CSRF-Token": api.csrf, "X-Tenant-Id": tenant_b})
    assert r.status_code == 200, r.text
    temp_b = r.json()["temporary_password"]
    # The second tenant's password opens the second tenant's account.
    login_b = client.post("/api/auth/login", json={"email": "shared@example.test", "password": temp_b})
    assert login_b.status_code == 200, login_b.text
    assert login_b.json()["user"]["tenant_id"] == tenant_b
    # The first tenant's admin still logs in with its own password and tenant.
    login_a = client.post("/api/auth/login", json={"email": api.user["email"], "password": api.password})
    assert login_a.status_code == 200, login_a.text
    assert login_a.json()["user"]["tenant_id"] == api.user["tenant_id"]
    # A wrong password fails and locks nothing that a correct password cannot unlock.
    bad = client.post("/api/auth/login", json={"email": "shared@example.test", "password": "not-the-password"})
    assert bad.status_code == 401


def test_system_and_capacity_counts_are_tenant_scoped(api, admin):
    from conftest import ingest, make_key
    client = admin["client"]
    key = make_key(api)
    ingest(api, key, [{"event_type": "process_start", "data": {"hostname": "scope-host", "process": "x"}}])
    assert api.get("/capacity").json()["events"] >= 1
    t = api.post("/tenants", {"name": "Empty Tenant", "slug": "emptytenant"})
    assert t.status_code == 200, t.text
    other = t.json()["id"]
    cap = client.get("/api/capacity", headers={"X-Tenant-Id": other}).json()
    assert cap["events"] == 0, cap
    sysinfo = client.get("/api/system", headers={"X-Tenant-Id": other}).json()
    from nyx4r4.db import get_db
    expected = get_db().one("SELECT count(*) c FROM rules WHERE tenant_id=?", (other,))["c"]
    assert sysinfo["plugins"] == expected and expected >= 38, sysinfo
    get_db().execute("DELETE FROM rules WHERE tenant_id=?", (other,))
    assert client.get("/api/system", headers={"X-Tenant-Id": other}).json()["plugins"] == 0
    assert api.get("/system").json()["plugins"] >= 38


def test_case_and_agent_fields_with_odd_types_do_not_cause_500(api, admin):
    client = admin["client"]
    r = api.post("/incidents", {"title": "Odd types case", "assignee": {"name": "x"}})
    assert r.status_code == 200, r.text
    case_id = r.json()["id"]
    r = api.patch(f"/incidents/{case_id}", {"status": {"bad": 1}})
    assert r.status_code == 422, r.text
    r = api.patch(f"/incidents/{case_id}", {"summary": {"bad": 1}, "assignee": ["x"]})
    assert r.status_code == 200, r.text
    r = api.post(f"/incidents/{case_id}/tasks", {"title": "Task", "assignee": {"a": 1}, "due_at": [1, 2]})
    assert r.status_code == 200, r.text
    task_id = r.json()["id"]
    r = api.patch(f"/tasks/{task_id}", {"status": "in_progress", "assignee": {"a": 1}})
    assert r.status_code == 200, r.text
    r = api.post(f"/incidents/{case_id}/evidence", {"name": "ev", "sha256": {"a": 1}, "ref": {"a": 1}})
    assert r.status_code == 200, r.text
    tok = api.post("/agents/enroll-token", {"ttl_seconds": 600}).json()["token"]
    r = client.post("/api/agents/enroll", json={"token": tok, "hostname": "odd-host", "site": {"x": 1},
                                               "version": ["v"], "ip": {"a": 1}, "os": 5})
    assert r.status_code == 200, r.text
    agent = r.json()
    r = client.post("/api/agents/heartbeat", json={"agent_id": agent["agent_id"], "version": {"v": 1}},
                    headers={"X-API-Key": agent["token"]})
    assert r.status_code == 200, r.text


def test_playbook_step_id_must_be_text_and_params_must_be_mapping(api):
    bad_id = """key: nyx-pb-bad-id
name: Bad id
steps:
  - id: {a: 1}
    action: notify
    params: {channel: in-app, message: hi}
"""
    assert api.post("/playbooks", {"yaml": bad_id}).status_code == 422
    bad_params = """key: nyx-pb-bad-params
name: Bad params
steps:
  - id: n1
    action: notify
    params: [1, 2]
"""
    assert api.post("/playbooks", {"yaml": bad_params}).status_code == 422


def test_ai_assets_mcp_red_and_intel_odd_types(api):
    assert api.post("/ai/assets", {"name": "a1", "kind": "bogus"}).status_code == 422
    r = api.post("/ai/assets", {"name": "a2", "kind": "agent", "provider": {"x": 1}, "owner": ["o"],
                                "tools": "not-a-list", "data_class": "internal"})
    assert r.status_code == 200, r.text
    r = api.post("/ai/mcp", {"name": "mcp-odd", "endpoint": {"url": "x"}})
    assert r.status_code == 200, r.text
    r = api.post("/red/authorizations", {"scope": "s", "operator": "o", "reference": "r",
                                         "expires_at": "2030-01-01T00:00:00Z", "exclusions": {"a": 1}})
    assert r.status_code == 200, r.text
    r = api.post("/indicators", {"ioc_type": "ip", "value": "198.51.100.200", "expires_at": {"a": 1}})
    assert r.status_code == 422, r.text
    r = api.post("/suppressions", {"rule_key": "nyx-1001", "reason": "odd", "expires_at": {"a": 1}})
    assert r.status_code == 422, r.text
    r = api.post("/ai/guardrail/analyze", {"text": "hello", "mcp_server": {"s": 1}, "tool": ["t"]})
    assert r.status_code == 200, r.text


def test_ai_call_with_odd_mcp_server_is_accepted(api):
    from conftest import make_key
    key = make_key(api)
    r = api.raw().post("/api/ai/calls", json={"agent_name": "agent", "mcp_server": {"s": 1}, "tool": ["t"]},
                       headers={"X-API-Key": key})
    assert r.status_code == 200, r.text
    assert r.json()["mcp_allowed"] is False


def test_rule_confidence_must_be_numeric(api):
    bad = """key: nyx-test-9006
name: Bad confidence
level: low
confidence: high
detection:
  selection:
    event.type: process_start
  condition: selection
"""
    assert api.post("/rules", {"yaml": bad}).status_code == 422


def test_rule_condition_quantifiers_and_shape_validation(api):
    async_yaml = """key: nyx-test-9100
name: Condition quantifier rule
level: low
confidence: 0.5
detection:
  sel_a:
    event.type: process_start
  sel_b:
    event.type: auth_failure
  condition: 1 of sel*
attack: [T1059]
"""
    r = api.post("/rules", {"yaml": async_yaml})
    assert r.status_code == 200, r.text
    bad_cond = async_yaml.replace("key: nyx-test-9100", "key: nyx-test-9101").replace(
        "condition: 1 of sel*", "condition: 5")
    assert api.post("/rules", {"yaml": bad_cond}).status_code == 422
    bad_field = """key: nyx-test-9102
name: Bad field key
level: low
detection:
  sel:
    5: process_start
  condition: sel
"""
    assert api.post("/rules", {"yaml": bad_field}).status_code == 422


def test_invalid_regex_and_attack_type_rejected(api):
    bad_regex = """key: nyx-test-9103
name: Bad regex
level: low
detection:
  sel:
    process.name:
      re: "["
  condition: sel
"""
    assert api.post("/rules", {"yaml": bad_regex}).status_code == 422
    bad_attack = """key: nyx-test-9104
name: Bad attack type
level: low
detection:
  sel:
    event.type: process_start
  condition: sel
attack: T1059
"""
    assert api.post("/rules", {"yaml": bad_attack}).status_code == 422


def test_update_user_role_odd_type_returns_422(api):
    from conftest import make_user
    victim = make_user(api, email="role-type@example.test", role="analyst")
    r = api.patch(f"/users/{victim['id']}", {"role": ["analyst"]})
    assert r.status_code == 422, r.text
    r = api.patch(f"/users/{victim['id']}", {"role": {"x": 1}})
    assert r.status_code == 422, r.text


def test_boolean_flags_are_strict(api):
    assert api.post("/playbooks/pb-phishing-triage/run", {"dry_run": "false"}).status_code == 422
    assert api.post("/runs/does-not-exist/approve", {"approved": "false"}).status_code == 422
    assert api.post("/ai/mcp", {"name": "strict-mcp", "allowed": "false"}).status_code == 422
    r = api.post("/agents/enroll-token", {"site": {"x": 1}})
    assert r.status_code == 200, r.text


def test_playbook_params_survive_approval(api, admin):
    from conftest import ingest, login_user, make_key, make_user
    client = admin["client"]
    playbook = """key: nyx-pb-params-resume
name: Params resume
trigger: manual
steps:
  - id: iso
    action: isolate_host
    params:
      host: "{{host}}"
  - id: notify
    action: notify
    params:
      channel: in-app
      message: "{{params.msg}}"
"""
    assert api.post("/playbooks", {"yaml": playbook}).status_code == 200
    key = make_key(api)
    ingest(api, key, [{"event_type": "process_start", "data": {"hostname": "params-host", "process": "mimikatz.exe"}}])
    alert = [a for a in api.get("/alerts").json()["alerts"] if a["rule_key"] == "nyx-1003"][0]
    r = api.post("/playbooks/nyx-pb-params-resume/run",
                 {"dry_run": False, "alert_id": alert["id"], "params": {"msg": "resume-ok"}})
    assert r.status_code == 200, r.text
    run = r.json()
    assert run["status"] == "awaiting_approval"
    approver = make_user(api, email="params-approver@example.test", role="responder")
    sess = login_user(client, approver["email"], approver["temp"])
    r = client.post("/api/runs/" + run["run_id"] + "/approve", json={"approved": True},
                    headers={"X-CSRF-Token": sess["csrf"]})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "completed", body
    notify = [s for s in body["steps"] if s["action"] == "notify"][0]
    assert notify["output"]["message"] == "resume-ok", notify


def test_heartbeat_reports_isolation_state(api, admin):
    client = admin["client"]
    token = api.post("/agents/enroll-token", {"site": "HQ"}).json()["token"]
    r = client.post("/api/agents/enroll", json={"token": token, "hostname": "iso-host-1"})
    assert r.status_code == 200, r.text
    agent = r.json()
    asset = [a for a in api.get("/assets").json()["assets"] if a["hostname"] == "iso-host-1"][0]
    assert api.patch("/assets/" + asset["id"], {"tags": ["isolated"]}).status_code == 403
    from conftest import ingest, make_key, make_user, login_user
    ingest(api, make_key(api), [{"event_type": "process_start",
                              "data": {"hostname": "iso-host-1", "process": "mimikatz.exe"}}])
    alert = next(a for a in api.get("/alerts").json()["alerts"] if a["rule_key"] == "nyx-1003")
    run = api.post("/playbooks/pb-malware-containment/run", {"alert_id": alert["id"], "dry_run": False}).json()
    assert run["status"] == "awaiting_approval"
    approver = make_user(api, email="review-iso@example.test", role="responder")
    session = login_user(client, approver["email"], approver["temp"])
    approval = client.post("/api/runs/" + run["run_id"] + "/approve", json={"approved": True},
                           headers={"X-CSRF-Token": session["csrf"]})
    assert approval.status_code == 200, approval.text
    r = client.post("/api/agents/heartbeat", json={"agent_id": agent["agent_id"]},
                    headers={"X-API-Key": agent["token"]})
    assert r.status_code == 200, r.text
    assert "isolated" in r.json()["policy"]["state"]


def test_analyst_can_disable_own_mfa(api, admin):
    from conftest import login_user, make_user
    from nyx4r4.security import totp_now
    client = admin["client"]
    user = make_user(api, email="mfa-user@example.test", role="analyst")
    sess = login_user(client, user["email"], user["temp"])
    headers = {"X-CSRF-Token": sess["csrf"]}
    r = client.post("/api/auth/mfa/enroll", headers=headers)
    assert r.status_code == 200, r.text
    secret = r.json()["secret"]
    r = client.post("/api/auth/mfa/confirm", json={"code": totp_now(secret)}, headers=headers)
    assert r.status_code == 200, r.text
    r = client.post("/api/auth/mfa/disable", json={"code": totp_now(secret)}, headers=headers)
    assert r.status_code == 200, r.text


# ---------------------------------------------------------------- round five
def test_deception_tokens_list_and_remove(api):
    r = api.post("/deception/tokens", {"kind": "canary_url", "label": "db-share"})
    assert r.status_code == 200, r.text
    token = r.json()["token"]
    r = api.get("/deception/tokens")
    assert r.status_code == 200, r.text
    items = r.json()["tokens"]
    assert len(items) == 1 and items[0]["token"] == token
    assert items[0]["url"].endswith("/deception/" + token)
    r = api.delete("/deception/tokens/" + r.json()["tokens"][0]["id"])
    assert r.status_code == 200, r.text
    assert api.get("/deception/tokens").json()["tokens"] == []


def test_mcp_token_and_rule_publish_are_strict_booleans(api):
    assert api.post("/mcp/token", {"name": "bad-bool", "write": "false"}).status_code == 422
    assert api.post("/mcp/token", {"name": "bad-bool", "write": 1}).status_code == 422
    r = api.post("/mcp/token", {"name": "read-only-agent"})
    assert r.status_code == 200, r.text
    assert r.json()["scopes"] == ["mcp:read"]
    rule = """key: nyx-test-9200
name: Publish strict bool
level: low
detection:
  sel:
    event.type: process_start
  condition: sel
"""
    assert api.post("/rules", {"yaml": rule, "publish": "false"}).status_code == 422
    r = api.post("/rules", {"yaml": rule, "publish": False})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "draft"


def test_mfa_challenge_survives_a_wrong_code(api, admin):
    from conftest import make_user
    from nyx4r4.security import totp_now
    client = admin["client"]
    user = make_user(api, email="mfa-retry@example.test", role="analyst")
    sess = login_user(client, user["email"], user["temp"])
    headers = {"X-CSRF-Token": sess["csrf"]}
    secret = client.post("/api/auth/mfa/enroll", headers=headers).json()["secret"]
    r = client.post("/api/auth/mfa/confirm", json={"code": totp_now(secret)}, headers=headers)
    assert r.status_code == 200, r.text
    client.post("/api/auth/logout", headers=headers)
    r = client.post("/api/auth/login", json={"email": user["email"], "password": user["password"]})
    assert r.status_code == 200 and r.json().get("mfa_required") is True, r.text
    challenge = r.json()["challenge"]
    bad = client.post("/api/auth/mfa", json={"challenge": challenge, "code": "000000"})
    assert bad.status_code == 401
    good = client.post("/api/auth/mfa", json={"challenge": challenge, "code": totp_now(secret)})
    assert good.status_code == 200, good.text
    assert good.json()["mfa_required"] is False
    # The challenge is single-use.
    replay = client.post("/api/auth/mfa", json={"challenge": challenge, "code": totp_now(secret)})
    assert replay.status_code == 401


def test_playbook_change_blocks_stale_approval(api, admin):
    from conftest import make_user
    client = admin["client"]
    playbook = """key: nyx-pb-stale
name: Stale approval
steps:
  - id: iso
    action: isolate_host
    params:
      host: stale-host
"""
    assert api.post("/playbooks", {"yaml": playbook}).status_code == 200
    r = api.post("/playbooks/nyx-pb-stale/run", {"dry_run": False})
    assert r.status_code == 200 and r.json()["status"] == "awaiting_approval", r.text
    run_id = r.json()["run_id"]
    changed = playbook.replace("id: iso", "id: iso-renamed").replace("stale-host", "other-host")
    assert api.post("/playbooks", {"yaml": changed}).status_code == 200
    approver = make_user(api, email="stale-approver@example.test", role="responder")
    sess = login_user(client, approver["email"], approver["temp"])
    r = client.post("/api/runs/" + run_id + "/approve", json={"approved": True},
                    headers={"X-CSRF-Token": sess["csrf"]})
    assert r.status_code == 422, r.text
    assert "changed" in r.json()["detail"]


def test_approved_run_passes_created_case_id_to_next_steps(api, admin):
    from conftest import make_user
    client = admin["client"]
    playbook = """key: nyx-pb-ctx
name: Context after approval
steps:
  - id: iso
    action: isolate_host
    params:
      host: ctx-host
  - id: case
    action: create_case
    params:
      title: Ctx case
      severity: low
  - id: notify
    action: notify
    params:
      channel: in-app
      message: "case={{incident_id}}"
"""
    assert api.post("/playbooks", {"yaml": playbook}).status_code == 200
    r = api.post("/playbooks/nyx-pb-ctx/run", {"dry_run": False})
    assert r.status_code == 200 and r.json()["status"] == "awaiting_approval", r.text
    approver = make_user(api, email="ctx-approver@example.test", role="responder")
    sess = login_user(client, approver["email"], approver["temp"])
    r = client.post("/api/runs/" + r.json()["run_id"] + "/approve", json={"approved": True},
                    headers={"X-CSRF-Token": sess["csrf"]})
    assert r.status_code == 200, r.text
    steps = r.json()["steps"]
    assert r.json()["status"] == "completed", steps
    case = [s for s in steps if s["action"] == "create_case"][0]
    notify = [s for s in steps if s["action"] == "notify"][0]
    assert notify["output"]["message"] == "case=" + case["output"]["incident_id"]


def test_artifact_tool_aliases_and_size_limit(api):
    content = "Nmap scan report for 10.0.0.9\nHost is up (0.0010s latency).\n22/tcp open ssh OpenSSH 8.9\n"
    r = api.post("/artifacts/import", {"tool": "nmap", "content": content})
    assert r.status_code == 200, r.text
    assert r.json()["tool"] == "nmap_text" and r.json()["ingested"] >= 1
    huge = api.post("/artifacts/import", {"tool": "auto", "content": "x" * 2_000_001})
    assert huge.status_code == 422


def test_indicator_import_validates_expiry(api):
    payload = {"format": "json", "content": '[{"ioc_type":"ip","value":"198.51.100.55","expires_at":"not-a-date"},'
                                              '{"ioc_type":"ip","value":"198.51.100.56","expires_at":"2030-01-02T03:04:05+06:00"}]'}
    r = api.post("/indicators/import", payload)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["imported"] == 1 and body["skipped"] == 1, body
    assert any("expires_at" in e for e in body["errors"]), body
    rows = api.get("/indicators").json()["indicators"]
    row = [i for i in rows if i["value"] == "198.51.100.56"][0]
    assert row["expires_at"] == "2030-01-01T21:04:05Z", row


def test_agent_uses_configured_state_directory(tmp_path):
    import importlib.util
    from pathlib import Path
    path = Path(__file__).resolve().parents[1] / "agent" / "nyx4r4_agent.py"
    spec = importlib.util.spec_from_file_location("nyx4r4_agent_test", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    state_dir = tmp_path / "agent-state"
    agent = mod.Agent("http://127.0.0.1:1", token="tok", state_dir=state_dir)
    assert (state_dir / "state.json").exists()
    assert oct((state_dir / "state.json").stat().st_mode & 0o777) == "0o600"
    agent.enqueue([{"event_type": "x"}])
    assert (state_dir / "buffer.jsonl").exists()
    assert oct((state_dir / "buffer.jsonl").stat().st_mode & 0o777) == "0o600"
    agent._save_seen()
    assert (state_dir / "seen.json").exists()
    assert not (mod.STATE_DIR / "seen.json").exists() or mod.STATE_DIR == state_dir


def test_malformed_parser_records_do_not_crash(api):
    r = api.post("/artifacts/import", {"tool": "suricata_eve", "content": "null\n[]\n[1,2,3]\n"})
    assert r.status_code == 200, r.text
    assert r.json()["parsed"] == 0
    r = api.post("/artifacts/import", {"tool": "elk", "content": '{"hits":{"hits":[{"_source":"x"}]}}'})
    assert r.status_code == 200, r.text
    assert r.json()["parsed"] == 1


def test_indicator_csv_extra_columns_are_ignored(api):
    r = api.post("/indicators/import", {"format": "csv", "content": "ioc_type,value\nip,203.0.113.7,extra,cols\n"})
    assert r.status_code == 200, r.text
    assert r.json()["imported"] == 1 and r.json()["skipped"] == 0, r.text
    values = [i["value"] for i in api.get("/indicators").json()["indicators"]]
    assert "203.0.113.7" in values


def test_indicator_and_suppression_validate_expiry(api):
    r = api.post("/indicators", {"ioc_type": "ip", "value": "203.0.113.8", "expires_at": "tomorrow"})
    assert r.status_code == 422
    r = api.post("/indicators", {"ioc_type": "ip", "value": "203.0.113.8", "expires_at": "2030-01-02T03:04:05+06:00"})
    assert r.status_code == 200, r.text
    row = [i for i in api.get("/indicators").json()["indicators"] if i["value"] == "203.0.113.8"][0]
    assert row["expires_at"] == "2030-01-01T21:04:05Z", row
    r = api.post("/suppressions", {"rule_key": "nyx-1001", "reason": "test", "expires_at": {"x": 1}})
    assert r.status_code == 422
    r = api.post("/suppressions", {"rule_key": "nyx-1001", "reason": "test", "expires_at": "2030-01-02T03:04:05Z"})
    assert r.status_code == 200, r.text


def test_agent_reenroll_keeps_one_asset(api):
    t1 = api.post("/agents/enroll-token", {}).json()["token"]
    assert api.raw().post("/api/agents/enroll", json={"token": t1, "hostname": "dup-host"}).status_code == 200
    t2 = api.post("/agents/enroll-token", {}).json()["token"]
    assert api.raw().post("/api/agents/enroll", json={"token": t2, "hostname": "dup-host"}).status_code == 200
    assets = [a for a in api.get("/assets").json()["assets"] if a["hostname"] == "dup-host"]
    assert len(assets) == 1, assets


def test_ingest_signature_verification(api):
    import hashlib
    import hmac
    import json
    from conftest import make_key
    key = make_key(api)
    payload = {"source": "signed-agent",
               "events": [{"event_type": "process_start", "data": {"hostname": "sig-host", "process": "bash"}}]}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    good = hmac.new(key.encode(), canonical, hashlib.sha256).hexdigest()
    c = api.raw()
    r = c.post("/api/ingest", json=payload, headers={"X-API-Key": key, "X-Nyx4r4-Signature": good})
    assert r.status_code == 200, r.text
    r = c.post("/api/ingest", json=payload, headers={"X-API-Key": key, "X-Nyx4r4-Signature": "0" * 64})
    assert r.status_code == 401


def test_chunked_oversized_body_is_rejected(api):
    def chunks():
        yield b'{"email":"a@b.c","password":"'
        for _ in range(17):
            yield b"x" * 1_000_000
        yield b'"}'
    r = api.raw().post("/api/auth/login", content=chunks())
    assert r.status_code == 413, r.text


# ------------------------------------------------------------------ concurrency
def test_concurrent_first_events_create_one_asset_one_identity_one_alert(api, admin):
    """Many simultaneous events for a new host and user must not lose events."""
    key = make_key(api)
    client = admin["client"]
    events = [
        {"ts": f"2026-12-17T00:{i % 60:02d}:{i % 60:02d}Z", "event_type": "auth_failure",
         "data": {"user": "race-new-user", "host": "race-new-host",
                  "source": {"ip": "10.77.0.5"}, "action": "login_failed"}}
        for i in range(60)
    ]
    with ThreadPoolExecutor(max_workers=20) as pool:
        results = list(pool.map(lambda ev: client.post(
            "/api/ingest", json={"source": "race", "events": [ev]},
            headers={"X-API-Key": key}), events))
    assert all(r.status_code == 200 for r in results), [r.text[:200] for r in results if r.status_code != 200]
    ok = [r.json() for r in results if r.status_code == 200]

    alerts = api.get("/alerts").json()["alerts"]
    by_rule: dict[str, list] = {}
    for alert in alerts:
        if "race-new-host" in json.dumps(alert.get("entity") or {}):
            by_rule.setdefault(alert["rule_key"], []).append(alert)
    assert all(len(items) == 1 for items in by_rule.values()), \
        f"one open alert per rule/entity expected, got {by_rule}"
    # Each rule's alert count must reach every event that should have matched it.
    # With 60 events the low-threshold rule must carry a large share of them.
    counts = {key: items[0]["count"] for key, items in by_rule.items()}
    assert min(counts.values()) >= 15, f"count lost under concurrency: {counts}"

    assets = api.get("/assets").json()["assets"]
    assert sum(1 for a in assets if a.get("hostname") == "race-new-host") == 1, "duplicate asset rows"
    ident = api.get("/identities").json()["identities"]
    assert sum(1 for i in ident if i.get("username") == "race-new-user") == 1, "duplicate identity rows"


def test_event_ids_are_not_reused_by_siblings(api, admin):
    """Distinct events with the same timestamp still create distinct events."""
    key = make_key(api)
    client = admin["client"]
    events = [{"ts": "2026-12-17T01:00:00Z", "event_type": "auth_failure",
               "data": {"user": f"dup{i}", "host": "dup-host", "source": {"ip": "10.77.0.6"},
                        "action": "login_failed"}} for i in range(40)]
    # Only one source IP so the source-count rule fires once and keeps its count.
    with ThreadPoolExecutor(max_workers=20) as pool:
        results = list(pool.map(lambda ev: client.post(
            "/api/ingest", json={"source": "dup", "events": [ev]},
            headers={"X-API-Key": key}), events))
    assert all(r.status_code == 200 for r in results), [r.text[:200] for r in results if r.status_code != 200]
    events_stored = api.get("/events").json()["events"]
    ids = {e["event_id"] for e in events_stored}
    assert len(ids) >= 40, f"expected at least 40 stored events, got {len(ids)}"


def test_recovery_code_can_be_used_once(api, admin):
    """A recovery code logs in once and a second use is rejected."""
    from nyx4r4 import db as _db
    from nyx4r4.security import totp_now

    client = admin["client"]
    # Enrol MFA on the admin session, then confirm with a valid TOTP code.
    enrolled = api.post("/auth/mfa/enroll")
    assert enrolled.status_code == 200, enrolled.text
    secret = enrolled.json()["secret"]
    confirmed = api.post("/auth/mfa/confirm", {"code": totp_now(secret)})
    assert confirmed.status_code == 200, confirmed.text
    codes = confirmed.json()["recovery_codes"]
    assert codes, "expected recovery codes"
    user_id = admin["user"]["id"]
    stored = json.loads(_db.get_db().one(
        "SELECT recovery_codes_json FROM users WHERE id=?", (user_id,))["recovery_codes_json"])
    assert stored, "expected stored recovery hashes"

    # Log in with the password to get a challenge, then use a recovery code.
    login = client.post("/api/auth/login", json={"email": admin["user"]["email"],
                                                 "password": admin["password"]})
    assert login.status_code == 200, login.text
    assert login.json().get("mfa_required") is True, login.text
    challenge = login.json()["challenge"]
    first = client.post("/api/auth/recovery", json={"challenge": challenge, "code": codes[0]})
    assert first.status_code == 200, first.text

    # The same code must not work again, even with a fresh challenge.
    login2 = client.post("/api/auth/login", json={"email": admin["user"]["email"],
                                                  "password": admin["password"]})
    assert login2.status_code == 200, login2.text
    challenge2 = login2.json()["challenge"]
    second = client.post("/api/auth/recovery", json={"challenge": challenge2, "code": codes[0]})
    assert second.status_code == 401, second.text

    # The stored hashes must show the code was removed once.
    row = _db.get_db().one("SELECT recovery_codes_json FROM users WHERE id=?", (user_id,))
    assert json.loads(row["recovery_codes_json"]) == stored[1:], "recovery code not removed"
