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
    for path in paths:
        row = report[yaml.safe_load(path.read_text())["key"]]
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
