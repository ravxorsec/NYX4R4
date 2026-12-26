import json
import random

import pytest
import yaml

from nyx4r4.autoimport import detect_tool, import_drop_folder
from nyx4r4.db import get_db
from nyx4r4.parsers import parse_artifact, MAX_TEXT
from nyx4r4.pipeline import ingest_event
from nyx4r4.review_formats import FORMATS


REPORTS = {
    "trivy": dict(
        SchemaVersion=2,
        ArtifactName="demo",
        Results=[
            dict(Vulnerabilities=[dict(VulnerabilityID="CVE-TEST", Severity="HIGH")])
        ],
    ),
    "grype": dict(
        descriptor={},
        source={},
        matches=[dict(vulnerability=dict(id="GHSA-test", severity="High"))],
    ),
    "bandit": dict(
        results=[dict(test_id="B101", issue_severity="HIGH", issue_text="omitted")]
    ),
    "semgrep": dict(
        results=[
            dict(
                check_id="demo.test", extra=dict(severity="ERROR"), path="../../omitted"
            )
        ]
    ),
    "sarif": dict(
        version="2.1.0", runs=[dict(results=[dict(ruleId="A1", level="error")])]
    ),
    "gitleaks": [
        dict(RuleID="test", File="omitted", Fingerprint="omitted", Secret="omitted")
    ],
    "dependency_check": dict(
        projectInfo={},
        reportSchema="1",
        dependencies=[dict(vulnerabilities=[dict(name="TEST", severity="high")])],
    ),
    "npm_audit": dict(
        auditReportVersion=2,
        vulnerabilities={"@demo/sample": dict(severity="critical")},
    ),
    "pip_audit": dict(fixes=[], dependencies=[dict(vulns=[dict(id="PYSEC-TEST")])]),
    "checkov": dict(
        check_type="terraform",
        summary={},
        results=dict(failed_checks=[dict(check_id="CKV_TEST", severity="HIGH")]),
    ),
}


@pytest.mark.parametrize("key", sorted(FORMATS))
def test_saved_report(key):
    text = json.dumps(REPORTS[key])
    assert detect_tool(text)[0] == key
    records, _ = parse_artifact(key, text)
    assert len(records) == 1 and "omitted" not in json.dumps(records)
    for bad in (text[:-1], "é" * (MAX_TEXT // 2 + 1), "[" * 2000, "null", "[]"):
        with pytest.raises(ValueError):
            parse_artifact(key, bad)
    rng = random.Random(11)
    for _ in range(50):
        pos = rng.randrange(len(text))
        try:
            parse_artifact(
                key,
                text[:pos]
                + rng.choice(["null", "[", '"', "{}", "false", "0"])
                + text[pos + 1 :],
            )
        except ValueError:
            pass


def test_import_all(api, admin):
    drop = admin["data_dir"] / "import"
    drop.mkdir(exist_ok=True)
    for name, report in REPORTS.items():
        (drop / (name + ".json")).write_text(json.dumps(report))
    t = api.user["tenant_id"]
    result = import_drop_folder(t)
    assert result["imported"] == len(FORMATS) and result["failed"] == 0
    db = get_db()
    assert (
        db.one(
            "SELECT count(*) n FROM events WHERE tenant_id=? AND event_type='scanner_finding'",
            (t,),
        )["n"]
        == 10
    )
    assert (
        db.one(
            "SELECT count(*) n FROM alerts WHERE tenant_id=? AND rule_key IN ('signal-scanner','nyx-1246','nyx-1247')",
            (t,),
        )["n"]
        == 9
    )


def test_channel_mapping():
    from tools.sigma_convert import convert
    from nyx4r4.replay import measure
    from nyx4r4.pipeline import normalize

    draft = convert("""title: Review service
logsource: {product: windows, service: security}
detection:
  a: {EventID: 4697}
  condition: a
level: medium
tags: [attack.t1543]
status: test
""")

    def event(channel):
        return normalize(
            {"channel": channel, "EventID": 4697, "host": {"os": "windows"}},
            "lab",
            "windows_event",
            "2026-01-01T00:00:00Z",
        )

    report = measure(yaml.safe_dump(draft), [event("security")], [event("application")])
    assert report["tp"] == 1 and report["fp"] == 0


def test_corroboration(api):
    from pathlib import Path

    t = api.user["tenant_id"]
    samples = json.loads(Path("detections/replay.json").read_text())

    def send(n, src, host):
        row = samples["nyx-" + str(n)]["positive"]
        row["data"]["hostname"] = host
        ingest_event(t, src, row)

    def correlated():
        return get_db().one(
            "SELECT * FROM alerts WHERE tenant_id=? AND rule_key='signal-cross-source'",
            (t,),
        )

    send(1184, "cloud", "lab")
    send(1188, "identity", "lab")
    send(1215, "edr", "other")
    assert not correlated()
    send(1215, "edr", "lab")
    assert "nyx-1184" in correlated()["explanation"]


def test_oversight_alerts(api):
    from nyx4r4 import ai_automation as ai

    t = api.user["tenant_id"]
    db = get_db()
    api.patch(
        "/ai/automation",
        {
            "enabled": True,
            "mode": "detect",
            "min_severity": "critical",
            "min_risk": 100,
        },
    )
    event = {
        "event_type": "scanner_finding",
        "data": {"rating": "high", "finding_id": "demo"},
    }
    alert_id = ingest_event(t, "lab", event)["alerts"][0]
    alert = db.required(
        "SELECT * FROM alerts WHERE tenant_id=? AND id=?", (t, alert_id)
    )
    assert ai.list_decisions(t)[0]["decision"] == "below_threshold"

    def record(mode, action):
        ai._record_decision(
            t,
            alert,
            {"mode": mode},
            "observed",
            {},
            [{"action": action}],
            "test",
            None,
            None,
            "fixture",
        )

    record("detect", "open_case")
    for i in range(10):
        record("protect", "open_case")
    rows = db.query(
        "SELECT * FROM alerts WHERE tenant_id=? AND rule_key='signal-ai-misbehavior'",
        (t,),
    )
    assert len(rows) == 3
    assert all(ai.evaluate_alert(t, r["id"], force=True)["skipped"] for r in rows)
    assert not db.one("SELECT 1 FROM incidents WHERE tenant_id=?", (t,))
    assert (
        db.one(
            "SELECT count(*) n FROM audit_events WHERE tenant_id=? AND action='ai.automation.anomaly'",
            (t,),
        )["n"]
        >= 3
    )


def test_oversized_batch_and_untrusted_references():
    payload = REPORTS["gitleaks"] * 501
    with pytest.raises(ValueError, match="Too many"):
        parse_artifact("gitleaks", json.dumps(payload))
    report = {
        "version": "2.1.0",
        "runs": [
            {
                "results": [
                    {
                        "ruleId": "A",
                        "message": {"text": "omitted"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "file:///omitted"}
                                }
                            }
                        ],
                    }
                ]
            }
        ],
    }
    assert "omitted" not in str(parse_artifact("sarif", json.dumps(report)))
    with pytest.raises(ValueError):
        detect_tool("x" * (MAX_TEXT + 1))


def test_air_gapped_case_floor(api, monkeypatch):
    from nyx4r4 import ai_automation as ai

    t = api.user["tenant_id"]
    monkeypatch.setattr(ai.settings, "deployment", "air-gapped")
    ai.save_config(
        t, {"enabled": True, "mode": "protect", "min_risk": 1, "open_case": True}, "lab"
    )
    result = ingest_event(
        t,
        "fixture",
        {
            "event_type": "aws_console",
            "data": {"user_type": "Root", "result": "Success", "mfa": "No"},
        },
    )
    assert result["alerts"]
    assert ai.list_decisions(t)[0]["mode"] == "detect"
    assert not get_db().one("SELECT 1 FROM incidents WHERE tenant_id=?", (t,))
