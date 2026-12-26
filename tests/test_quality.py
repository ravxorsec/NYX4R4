"""Acceptance gates against synthetic events only."""

import random
from pathlib import Path
import pytest
import yaml
from tools.sigma_convert import convert
from nyx4r4.replay import bundled, measure
from nyx4r4.log_profiles import profile
from nyx4r4.parsers import PARSERS, parse_artifact


def test_replay_every_rule():
    paths = list((Path(__file__).resolve().parents[1] / "detections").glob("*.yml"))
    report = bundled()
    assert len(paths) == len(report) > 0
    signatures = set()
    for path in paths:
        rule = yaml.safe_load(path.read_text())
        assert rule["quality"] in ("test", "stable", "experimental")
        assert rule["attack"] and rule["level"]
        signature = yaml.safe_dump({k: rule.get(k) for k in ("detection", "threshold", "sequence")})
        assert signature not in signatures, path
        signatures.add(signature)
        row = report[rule["key"]]
        assert row["precision"] == row["recall"] == 1, path
        assert row["tn"] >= 2 and row["tp"] == 1


SOURCE = """title: Synthetic editor
logsource: {category: process_creation, product: windows}
tags: [attack.t1059]
level: medium
status: test
detection:
  selected:
    CommandLine|contains: synthetic
  condition: selected
"""


def test_translate():
    draft = convert(SOURCE)
    assert draft["status"] == "draft" and draft["attack"] == ["T1059"]
    positive = {
        "event.type": "process_start",
        "host.os": "windows",
        "process.command_line": "synthetic editor",
    }
    result = measure(
        yaml.safe_dump(draft), [positive], [dict(positive, **{"host.os": "linux"})]
    )
    assert result["precision"] == result["recall"] == 1
    for bad in ["1 of them", "nyx_scope", "unknown"]:
        with pytest.raises(ValueError):
            convert(SOURCE.replace("condition: selected", "condition: " + bad))
    for bad in ["CommandLine|re", "Unknown"]:
        with pytest.raises(ValueError):
            convert(SOURCE.replace("CommandLine|contains", bad))


def test_artifact_boundary():
    rng = random.Random(22)
    for data in [
        "[null]",
        '{"events":[null]}',
        '{"field":"\\ud800"}',
        "[1e999]",
        "\ud800",
        "[" * 1200 + "]" * 1200,
    ] + ["".join(chr(rng.randrange(128)) for _ in range(96)) for i in range(32)]:
        profile(data)
        for tool in PARSERS:
            try:
                parse_artifact(tool, data)
            except ValueError:
                pass


def test_profiles():
    for header, sep in [("LEEF:1.0|a|b|1|2|", "\t"), ("LEEF:2.0|a|b|1|2|0x5E|", "^")]:
        row = profile(header + sep.join(["src=192.0.2.1", "dst=::1", "action=DROP"]))
        assert row == dict(
            format="leef", family="custom", src="192.0.2.1", dst="::1", action="drop"
        )
    assert (
        profile(
            '{"eventSource":"ec2.amazonaws.com","eventName":"RunInstances","sourceIPAddress":"192.0.2.1"}'
        )["action"]
        == "runinstances"
    )


def test_visibility(api):
    from nyx4r4.pipeline import ingest_event
    from nyx4r4.db import get_db

    tenant = api.user["tenant_id"]
    assert api.get("/visibility").json()["sample"] == 0
    for ts in ("bad", "2001-01-01T00:00:00Z"):
        ingest_event(tenant, "edge", {"ts": ts, "event_type": "custom"})
    get_db().execute(
        "INSERT INTO events(tenant_id,event_id,ts,ingest_at,source,event_type,raw_json,normalized_json) VALUES('other','test','x','x','private','x','{}','{}')"
    )
    (row,) = api.get("/visibility").json()["sources"]
    assert row["count"] == 2 and row["invalid"] == row["skew"] == 1
    rules = api.get("/rules").json()["rules"]
    assert all(r["replay"] for r in rules)
    key = rules[0]["key"]
    get_db().execute(
        "UPDATE rules SET yaml=yaml || ' ' WHERE tenant_id=? AND rule_key=?",
        (tenant, key),
    )
    assert api.get("/rules").json()["rules"][0]["replay"] is None


def test_display(api):
    prefs = dict(theme="contrast", accent="#00afff", intent="direct")
    assert api.put("/display", prefs).status_code == 200
    assert api.put("/display", dict(prefs, accent="url(test)")).status_code == 422
    assert api.get("/display").json() == prefs


def test_feature_block(monkeypatch):
    from nyx4r4 import ai_runtime as ai

    monkeypatch.setattr(ai.settings, "ai_disabled", False)
    monkeypatch.setattr(ai.settings, "ai_disabled_tasks", ("hunt",))
    monkeypatch.setattr(ai, "chat", lambda *a, **kw: pytest.fail("model called"))
    assert "server policy" in ai.run_task("hunt", {}, model="test")["content"]


def test_matcher_boundaries():
    from nyx4r4.detection import (
        match_selection,
        parse_condition,
        parse_rule,
        DetectionEngine,
    )

    assert match_selection({"x": {"exists": False}}, {})
    assert not match_selection({"x": {"exists": False}}, {"x": None})
    assert match_selection({"x": {"exists": True}}, {"x": None})
    for op, limit, expected in [
        ("lt", 2, False),
        ("lte", 2, True),
        ("gt", 2, False),
        ("gte", 2, True),
    ]:
        assert match_selection({"x": {op: limit}}, {"x": 2}) is expected
        for bad in ["nan", "inf", {}, None, "bad"]:
            assert not match_selection({"x": {op: limit}}, {"x": bad})
    for op in ["startswith", "endswith", "contains|all"]:
        assert match_selection({"x": {op: "ABC"}}, {"x": "abc"})
        assert not match_selection({"x": {op: "zzz"}}, {"x": "abc"})
    assert match_selection({"keywords": ["test"]}, {"log": "Test"})
    assert not match_selection({"keywords": ["test"]}, {"log": "other"})
    for cond in ["1 of them", "all of sel*", "not sel2 or sel1"]:
        assert parse_condition(cond, ["sel1", "sel2"])({"sel1": True, "sel2": True})
    for cond in ["1 of other*", "sel1 sel2", "and", "(", "not", "sel1 and"]:
        with pytest.raises(ValueError):
            parse_condition(cond, ["sel1", "sel2"])
    rule = convert(SOURCE)
    for patch in [dict(threshold=dict(count=x)) for x in [0, False, 1.5, "zero"]] + [
        dict(sequence=[]),
        dict(sequence=[{}]),
        dict(group_by=[1]),
        dict(attack="bad"),
        dict(confidence=-1),
        dict(confidence="bad"),
        dict(logsource=[]),
        dict(key=""),
        dict(name=""),
    ]:
        with pytest.raises(ValueError):
            parse_rule(yaml.safe_dump({**rule, **patch}))
    for invalid in [{"exists": "false"}, {"gte": "NaN"}, {"lt": "bad"}, {"other": 1}]:
        broken = {"selected": {"x": invalid}, "condition": "selected"}
        with pytest.raises(ValueError):
            parse_rule(yaml.safe_dump(dict(rule, detection=broken)))
    engine = DetectionEngine("synthetic", replay_text=yaml.safe_dump(rule))
    config = {"group_by": ["first", "second"], "count": 2}
    record = engine._record_threshold
    assert record("lab", config, {"first": "a|b", "second": "c"}) is None
    assert record("lab", config, {"first": "a", "second": "b|c"}) is None
    assert record("lab", config, {"first": "a|b", "second": "c"}) == 2


def test_library_ingest_and_negative_controls(api):
    import json
    from nyx4r4.db import get_db
    from nyx4r4.pipeline import ingest_event, normalize
    from nyx4r4.detection import engine_for

    tenant = api.user["tenant_id"]
    engine = engine_for(tenant)
    root = Path(__file__).resolve().parents[1] / "detections"
    samples = json.loads((root / "replay.json").read_text())
    assert set(samples) == {r["key"] for r in engine.rules if int(r["key"][4:]) > 1038}
    coverage = api.get("/coverage").json()["techniques"]
    covered = {row["id"] for row in coverage if row["status"] == "covered"}
    assert {tid for rule in engine.rules for tid in rule["attack"]} <= covered
    for key, pair in samples.items():
        for event in pair["negatives"]:
            engine.reset_state()
            row = normalize(event["data"], "synthetic", event["event_type"], "2026-01-01T00:00:00Z")
            matches = {m["rule_key"] for m in engine.evaluate(row)}
            assert not matches.intersection(samples), (key, matches, event)
        engine.reset_state()
        result = ingest_event(tenant, "synthetic", pair["positive"])
        hits = [get_db().required("SELECT rule_key FROM alerts WHERE id=? AND tenant_id=?",
                                 (aid, tenant))["rule_key"] for aid in result["alerts"]]
        assert [k for k in hits if k in samples] == [key], (key, hits)
    # A more specific download match must produce one incident. Without
    # the specific rule, the parent-child rule must still fire.
    from nyx4r4.detection import DetectionEngine
    for parent, expected in (("nginx", "nyx-1088"), ("postgres", "nyx-1089")):
        event = normalize({"parent": parent, "process": "bash", "command": "curl | fixture"},
                          "agent", "process_start", "2026-01-01T00:00:00Z")
        assert [m["rule_key"] for m in engine.evaluate(event)] == ["nyx-1002"]
        text = next(root.glob(expected + "-*.yml")).read_text()
        assert DetectionEngine("lab", replay_text=text).evaluate(event)[0]["rule_key"] == expected
    # Real-world variants that should stay quiet.
    for payload in ({"provider": "gcp", "action": "setIamPolicy", "member": "group:staff"},
                    {"provider": "aws", "action": "PutBucketAcl", "acl": "private"}):
        assert not ingest_event(tenant, "synthetic", {"data": payload})["alerts"]


    # A tenant edit to all rules for one mapped technique invalidates its score.
    selected = next(row for row in coverage if row["status"] == "covered")
    for key in selected["rules"]:
        get_db().execute("UPDATE rules SET yaml=yaml || ? WHERE tenant_id=? AND rule_key=?",
                         ("\n# tenant edit", tenant, key))
    revised = api.get("/coverage").json()["techniques"]
    assert next(row for row in revised if row["id"] == selected["id"])["status"] == "partial"


def test_review_playbooks_match_linked_alerts(api):
    import json
    from nyx4r4.pipeline import ingest_event
    from nyx4r4.soar import run_playbook
    tenant = api.user["tenant_id"]
    root = Path(__file__).resolve().parents[1] / "detections"
    samples = json.loads((root / "replay.json").read_text())
    for key in sorted(samples):
        if int(key[4:]) < 1236:
            continue
        event = samples[key]["positive"]
        rule = yaml.safe_load(next(root.glob(key+"-*.yml")).read_text())
        book = rule["response"].split()[1].rstrip(".")
        ids = ingest_event(tenant, "synthetic", event)["alerts"]
        details = [api.get("/alerts/" + aid).json() for aid in ids]
        assert [r["rule_key"] for r in details] == [key]
        linked, = [r for r in details if r["rule_key"] == key]
        assert linked["suggested_playbook"] == book
        alert = linked["id"]
        plan = run_playbook(tenant, book, actor="tester", alert_id=alert, dry_run=True)
        assert plan["status"] == "dry_run"
        case = plan["steps"][0]
        assert case["action"] == "create_case" and rule["name"] in case["params"]["title"]


def test_library_playbooks(api):
    from nyx4r4.db import get_db
    from nyx4r4.pipeline import ingest_event
    from nyx4r4.soar import ACTIONS, PlaybookError, approve_run, run_playbook

    db = get_db()
    tenant = api.user["tenant_id"]
    payload = {"event_type": "email_threat", "data": {
        "host": "lab.example.test", "username": "training", "src_ip": "192.0.2.8",
        "path": "/samples/fixture.txt", "email": {"sender": "fixture@sender.example.test"}}}
    alert = ingest_event(tenant, "synthetic", payload)["alerts"][0]
    keys = set()
    for path in sorted((Path(__file__).resolve().parents[1] / "playbooks").glob("*.yml")):
        book = yaml.safe_load(path.read_text())
        key = book["key"]
        assert key not in keys
        keys.add(key)
        if book.get("requires_entity"):
            empty = run_playbook(tenant, key, actor="operator", dry_run=True)
            assert not empty["steps"][0]["would_execute"]
            with pytest.raises(PlaybookError, match="Missing alert entity fields"):
                run_playbook(tenant, key, actor="operator", dry_run=False)
        args = dict(actor="operator@example.test", alert_id=alert, params={"host": "lab.example.test"})
        before = db.required("SELECT COUNT(*) n FROM incidents WHERE tenant_id=?", (tenant,))
        preview = run_playbook(tenant, key, dry_run=True, **args)
        assert preview["status"] == "dry_run"
        assert db.required("SELECT COUNT(*) n FROM incidents WHERE tenant_id=?", (tenant,)) == before
        assert len(preview["steps"]) == len(book["steps"])
        gates = 0
        for plan, step in zip(preview["steps"], book["steps"]):
            assert plan["would_execute"]
            spec = ACTIONS[step["action"]]
            assert plan["preview"]["action"] == step["action"]
            assert plan["requires_approval"] == (spec["impact"] == "high" or bool(step.get("approval")))
            gates += int(plan["requires_approval"])
            for field, kind in spec["params"].items():
                if not kind.endswith("?"):
                    assert plan["params"].get(field), (key, field, plan)
        result = run_playbook(tenant, key, dry_run=False, **args)
        for _ in range(gates):
            assert result["status"] == "awaiting_approval", (key, result)
            with pytest.raises(PlaybookError, match="own"):
                approve_run(tenant, result["run_id"], approver=args["actor"], approver_id="operator")
            result = approve_run(tenant, result["run_id"], approver="reviewer@example.test",
                                 approver_id="reviewer")
        assert result["status"] == "completed", (key, result)
        assert len(result["steps"]) == len(preview["steps"])
        for done, planned in zip(result["steps"], preview["steps"]):
            assert done["status"] == "completed" and done["params"] == planned["params"]
            output = done["output"]
            if done["action"] == "create_case":
                assert db.one("SELECT 1 FROM incident_alerts WHERE incident_id=? AND alert_id=?",
                              (output["incident_id"], alert))
                tasks = db.query("SELECT title FROM tasks WHERE tenant_id=? AND incident_id=? ORDER BY rowid",
                                 (tenant, output["incident_id"]))
                assert [r["title"] for r in tasks] == [planned["params"][k] for k in ("verify", "follow_up")
                                                        if k in planned["params"]]
            if done["action"] == "generate_report":
                assert Path(output["path"]).is_file()
            if done["action"] in ("collect_artifact", "quarantine_file", "notify"):
                assert output["status"] == "request_only"
    assert len(keys) == len(api.get("/playbooks").json()["playbooks"])
