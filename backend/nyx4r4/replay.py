"""Synthetic acceptance tests. Never write events or read tenant telemetry."""

import json
from functools import lru_cache
from hashlib import sha256
from pathlib import Path
from typing import Any

from .detection import DetectionEngine, parse_rule
from .pipeline import normalize


def examples() -> dict[int, tuple[list[dict], list[dict]]]:
    def event(kind="generic", **fields):
        return normalize(fields, "synthetic", kind, "2026-01-01T00:00:00Z")

    failed = event("auth_failure", username="fixture", source_ip="192.0.2.4")
    success = event("auth_success", username="fixture")
    spray = [event("auth_failure", username=f"account-{i}", source_ip="192.0.2.5") for i in range(10)]
    discovery = event(process="whoami", host="lab")
    file = event("file_modified", category="file", host="lab")
    cases = {
        1: ([failed] * 5, [failed] * 4),
        2: (
            [event(process="sh", command="curl | fixture")],
            [event(process="sh", command="curl")],
        ),
        3: ([event(process="procdump.exe")], [event(process="editor.exe")]),
        4: (
            [event(process="pwsh.exe", command="sample -nop")],
            [event(process="pwsh.exe", command="sample")],
        ),
        5: (spray, spray[:-1]),
        8: (
            [event("file_change", path="/etc/passwd")],
            [event("file_change", path="/tmp/passwd")],
        ),
        9: (
            [event("dns_query", dns="api.openai.com")],
            [event("dns_query", dns="example.test")],
        ),
        10: ([discovery] * 8, [discovery] * 7),
        11: ([file] * 60, [file] * 59),
        12: (
            [event("mcp_tool_call", action="export_all")],
            [event("mcp_tool_call", action="read")],
        ),
        13: ([failed, success], [success, failed]),
        14: (
            [event(provider="aws", action="PutBucketAcl", acl="public-read")],
            [event(provider="aws", action="GetBucketAcl", acl="public-read"),
             event(provider="aws", action="PutBucketAcl", acl="private"),
             event(provider="aws", action="PutBucketAcl")],
        ),
        17: ([event(command="DROP TABLE fixture")], [event(command="SELECT fixture")]),
        18: ([event(command="AKIA" + "0" * 16)], [event(command="AKIA" + "0" * 15)]),
        19: ([event("asset_service", port=23)], [event("asset_service", port=443)]),
        20: (
            [event("ids_alert", ids={"severity": 1})],
            [event("ids_alert", ids={"severity": 3})],
        ),
        21: (
            [event("ghidra_indicator", symbol="VirtualAllocEx")],
            [event("ghidra_indicator", symbol="printf")],
        ),
        23: (
            [event("sandbox_report", sandbox={"verdict": "malicious"})],
            [event("sandbox_report", sandbox={"verdict": "clean"})],
        ),
        25: (
            [event("vuln_finding", vuln={"cvss": 9.0})],
            [event("vuln_finding", vuln={"cvss": 8.9})],
        ),
        26: (
            [event("hids_alert", hids={"level": 10})],
            [event("hids_alert", hids={"level": 9})],
        ),
    }
    kinds = {
        6: "account_created",
        7: "honeytoken_access",
        15: "usb_insert",
        16: "mcp_tool_changed",
        22: "exploit_attempt",
        24: "av_detection",
        27: "honeypot_hit",
        28: "ai_guardrail_violation",
        29: "network_beacon",
        30: "network_port_scan",
        31: "network_dns_tunnel",
        32: "network_exfil",
        33: "email_threat",
        34: "zero_trust_denied",
        35: "payment_threat",
        36: "erp_threat",
        37: "exposure_found",
        38: "mcp_behavior_change",
    }
    for number, kind in kinds.items():
        cases[number] = ([event(kind)], [event(kind + "_test")])
    # These are ingest envelopes, kept separate from the selectors under test.
    path = Path(__file__).resolve().parents[2] / "detections" / "replay.json"
    if path.is_file():
        def sample(row):
            return normalize(row["data"], "synthetic", row["event_type"], "2026-01-01T00:00:00Z")

        for key, pair in json.loads(path.read_text(encoding="utf-8")).items():
            number = int(key.removeprefix("nyx-")) - 1000
            if number in cases:
                raise ValueError(f"duplicate replay key {key}")
            cases[number] = ([sample(pair["positive"])], [sample(row) for row in pair["negatives"]])
    return cases


def measure(text: str, positive: list[dict], negative: list[dict]) -> dict[str, Any]:
    engine = DetectionEngine("synthetic", replay_text=text)
    benign = [
        normalize(
            {"username": "fixture"}, "lab", "auth_success", "2026-01-01T00:00:00Z"
        )
    ]
    hits = []
    for stream in (positive, negative, benign):
        engine.reset_state()
        hits.append([i for i, item in enumerate(stream) if engine.evaluate(item)])
    tp = int(len(positive) - 1 in hits[0])
    fp = sum(len(indices) for indices in hits) - tp
    return {
        "tp": tp,
        "fp": fp,
        "fn": 1 - tp,
        "tn": len(positive) + len(negative) - fp,
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp,
        "events": len(positive) + len(negative) + 1,
        "digest": sha256(text.encode()).hexdigest(),
    }


@lru_cache(maxsize=1)
def bundled() -> dict[str, dict[str, Any]]:
    cases = examples()
    report = {}
    for path in sorted(
        (Path(__file__).resolve().parents[2] / "detections").glob("*.yml")
    ):
        text = path.read_text(encoding="utf-8")
        key = parse_rule(text)["key"]
        number = int(key.removeprefix("nyx-")) - 1000
        if number in cases:
            report[key] = measure(text, *cases[number])
    return report
