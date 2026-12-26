"""Defensive checks for source evidence, typed matching and limits."""

import json
import pytest
from nyx4r4.parsers import PARSERS, MAX_TEXT, parse_artifact
from nyx4r4.pipeline import ingest_event
from nyx4r4.detection import match_selection


def test_numeric_evidence():
    def check(actual, expected):
        return match_selection({"raw.code": expected}, {"raw": {"code": actual}})

    assert check("201", 201)
    assert not check(True, 1)
    assert not check(False, {"lt": 1})
    assert not check(10**600, 201)
    assert not check("9007199254740993", 9007199254740992)
    assert not check("1e999", {"gte": 1})


def test_all_import_bounds():
    for name in PARSERS:
        for value in (
            None,
            {},
            b"bytes",
            "x" * (MAX_TEXT + 1),
            "é" * (MAX_TEXT // 2 + 1),
        ):
            with pytest.raises(ValueError):
                parse_artifact(name, value)


def test_scanner_and_flow_evidence(api):
    tenant = api.user["tenant_id"]
    records = {
        "gitleaks": (
            [
                dict(
                    RuleID="generic-api-key",
                    File="fixture",
                    Fingerprint="fixture",
                    Secret="never-retain",
                )
            ],
            "nyx-1246",
        ),
        "bandit": (
            dict(
                results=[
                    dict(
                        test_id="B501", issue_severity="HIGH", issue_text="never-retain"
                    )
                ]
            ),
            "nyx-1248",
        ),
        "trivy": (
            dict(
                SchemaVersion=2,
                ArtifactName="fixture",
                Results=[
                    dict(
                        Vulnerabilities=[
                            dict(VulnerabilityID="CVE-2099-1001", Severity="CRITICAL")
                        ]
                    )
                ],
            ),
            "nyx-1247",
        ),
        "grype": (
            dict(
                descriptor={},
                source={},
                matches=[
                    dict(vulnerability=dict(id="CVE-2099-1002", severity="Critical"))
                ],
            ),
            "nyx-1247",
        ),
        "npm_audit": (
            dict(
                auditReportVersion=2,
                vulnerabilities={"fixture": dict(severity="critical")},
            ),
            "nyx-1247",
        ),
        "dependency_check": (
            dict(
                projectInfo={},
                reportSchema="1",
                dependencies=[
                    dict(
                        vulnerabilities=[
                            dict(name="CVE-2099-1003", severity="critical")
                        ]
                    )
                ],
            ),
            "nyx-1247",
        ),
        "zeek_conn": (
            "#fields\tts\tid.orig_h\tid.resp_h\tid.resp_p\tproto\tservice\torig_bytes\tresp_bytes\tconn_state\n1767225600\t192.0.2.5\t198.51.100.7\t25\ttcp\tsmtp\t120000000\t810\tSF\n",
            "nyx-1256",
        ),
    }
    for name, (doc, key) in records.items():
        events, _ = parse_artifact(
            name,
            doc if isinstance(doc, str) else json.dumps(doc),
            target=name + ".example.test",
        )
        assert "never-retain" not in json.dumps(events)
        row = ingest_event(tenant, events[0]["source"], events[0])
        assert key in [
            api.get("/alerts/" + a).json()["rule_key"] for a in row["alerts"]
        ], name


def test_scanner_severity_and_fallback(api):
    def submit(tool, identifier):
        row = ingest_event(
            api.user["tenant_id"],
            "artifact:" + tool,
            {
                "event_type": "scanner_finding",
                "data": {"tool": tool, "rating": "critical", "finding_id": identifier},
            },
        )
        (aid,) = row["alerts"]
        return api.get("/alerts/" + aid).json()

    first = submit("trivy", "CVE-2099-1234")
    assert first["rule_key"] == "nyx-1247" and first["severity"] in {"high", "critical"}
    assert first["entity"]["finding"] == "CVE-2099-1234"
    assert submit("trivy", "CVE-2099-5678")["id"] != first["id"]
    assert submit("sarif", "fixture")["rule_key"] == "signal-scanner"


def test_suppression_disposition():
    sarif = {
        "version": "2.1.0",
        "runs": [
            {
                "results": [
                    {
                        "ruleId": status,
                        "level": "error",
                        "suppressions": [{"kind": "external", "status": status}],
                    }
                    for status in ("underReview", "rejected", "accepted")
                ]
            }
        ],
    }
    findings, _ = parse_artifact("sarif", json.dumps(sarif))
    assert [e["data"]["finding_id"] for e in findings] == ["underReview", "rejected"]
    data = {
        "results": [
            dict(
                check_id=str(i),
                path="unused",
                extra=dict(severity="ERROR", is_ignored=value),
            )
            for i, value in enumerate((True, False, "false"))
        ]
    }
    findings, _ = parse_artifact("semgrep", json.dumps(data))
    assert [e["data"]["finding_id"] for e in findings] == ["1", "2"]
