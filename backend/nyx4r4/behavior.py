"""Bounded sensor summaries. No samples are executed and no network calls are made."""

from __future__ import annotations

import math
import statistics
from collections import Counter
from hashlib import sha256
from typing import Any

from .db import j
from .detection import _extract_entity


def _number(value: Any) -> float:
    if type(value) in (int, float) and 0 <= value <= 1e12:
        return float(value)
    return 0.0


def _text(value: Any) -> str:
    return value[:120].lower() if isinstance(value, str) else ""


def signals(kind: str, data: dict) -> list[str]:
    reasons = []
    if kind in (
        "process_start",
        "script_observation",
        "binary_observation",
        "sandbox_report",
    ):
        parent = (
            _text(data.get("parent_process"))
            .replace(chr(92), "/")
            .split("/")[-1]
            .removesuffix(".exe")
        )
        child = (
            _text(data.get("process"))
            .replace(chr(92), "/")
            .split("/")[-1]
            .removesuffix(".exe")
        )
        if parent in ("winword", "excel", "outlook") and child in (
            "powershell",
            "pwsh",
            "cmd",
            "wscript",
            "mshta",
        ):
            reasons.append("Office application spawned a command interpreter")
        if (
            _number(data.get("decode_layers")) >= 2
            and data.get("dynamic_execution") is True
        ):
            reasons.append("Multiple decoding stages followed by dynamic execution")
        hist = data.get("byte_counts")
        if (
            isinstance(hist, list)
            and len(hist) == 256
            and all(type(n) is int and 0 <= n <= 2**32 for n in hist)
        ):
            total = sum(hist)
            if total >= 4096:
                entropy = -sum((n / total) * math.log2(n / total) for n in hist if n)
                if entropy >= 7.6 and data.get("packed") is True:
                    reasons.append(f"Packed sample with {entropy:.2f} bits per byte")
        calls = data.get("api_sequence")
        if isinstance(calls, list):
            stream = iter(_text(x) for x in calls[:128])
            if all(step in stream for step in ("allocate", "write", "execute")):
                reasons.append("Ordered memory allocation, write and execution")
        report = data.get("sandbox")
        if isinstance(report, dict) and _text(report.get("verdict")) in (
            "malicious",
            "suspicious",
        ):
            reasons.append("Imported sandbox reported suspicious behavior")
    elif kind in ("email_observation", "email_threat"):
        if data.get("lookalike_domain") is True and data.get("payment_change") is True:
            reasons.append("Lookalike sender requesting changed payment details")
        if data.get("reply_to_mismatch") is True and data.get("urgent") is True:
            reasons.append("Urgent request with mismatched reply address")
        if data.get("media_authenticity_warning") is True:
            reasons.append("Sensor flagged media authenticity for human verification")
    elif kind == "session_observation":
        intervals = data.get("intervals_ms")
        if (
            isinstance(intervals, list)
            and 8 <= len(intervals) <= 128
            and all(_number(x) > 0 for x in intervals)
        ):
            if (
                statistics.pstdev(intervals) <= statistics.mean(intervals) * 0.03
                and _number(data.get("failed_accounts")) >= 5
            ):
                reasons.append(
                    "Regular request cadence across failed sign-ins for multiple accounts"
                )
        if data.get("headless") is True and _number(data.get("challenge_retries")) >= 5:
            reasons.append("Headless session repeatedly retried a challenge")
    if (
        kind
        in (
            "session_observation",
            "binary_observation",
            "script_observation",
            "email_observation",
            "sandbox_report",
            "process_start",
        )
        and data.get("novel_behavior") is True
    ):
        reasons.append("Sensor flagged a novel pattern requiring review")
    return reasons


def match(event: dict) -> dict | None:
    kind = event["event"]["type"]
    reasons = signals(kind, event["raw"])
    if not reasons:
        return None
    entity = _extract_entity(event)
    key = "behavior-" + kind
    digest = sha256(
        j([key, entity, event["event"]["source"], reasons]).encode()
    ).hexdigest()
    strong = len(reasons) >= 2 and not any("novel" in r for r in reasons)
    return dict(
        rule_key=key,
        name="Review · " + reasons[0],
        level="high" if strong else "medium",
        confidence=0.85 if strong else 0.55,
        description=". ".join(reasons) + ". Verify against source records.",
        entity=entity,
        attack=[],
        count=len(reasons),
        dedup_key=digest,
    )


# Inert synthetic summaries. Labels describe review decisions, never authorship.
CASES: list[tuple[str, dict, bool]] = [
    ("script_observation", {"decode_layers": 3, "dynamic_execution": True}, True),
    ("script_observation", {"decode_layers": 3}, False),
    ("process_start", {"parent_process": "excel.exe", "process": "pwsh.exe"}, True),
    ("process_start", {"parent_process": "excel.exe", "process": "print"}, False),
    ("binary_observation", {"api_sequence": ["allocate", "write", "execute"]}, True),
    ("binary_observation", {"api_sequence": ["write", "allocate"]}, False),
    ("binary_observation", {"byte_counts": [32] * 256, "packed": True}, True),
    ("binary_observation", {"byte_counts": [32] * 256}, False),
    ("sandbox_report", {"sandbox": {"verdict": "malicious"}}, True),
    ("sandbox_report", {"sandbox": {"verdict": "clean"}}, False),
    ("email_observation", {"lookalike_domain": True, "payment_change": True}, True),
    ("email_observation", {"payment_change": True}, False),
    ("email_observation", {"reply_to_mismatch": True, "urgent": True}, True),
    ("email_observation", {"urgent": True}, False),
    ("session_observation", {"intervals_ms": [100] * 9, "failed_accounts": 7}, True),
    ("session_observation", {"intervals_ms": [100] * 9, "failed_accounts": 1}, False),
    ("session_observation", {"headless": True, "challenge_retries": 6}, True),
    ("session_observation", {"headless": True}, False),
]


def evaluate() -> dict:
    counts = Counter(
        ("t" if bool(signals(kind, data)) == label else "f")
        + ("p" if signals(kind, data) else "n")
        for kind, data, label in CASES
    )
    tp = counts["tp"]
    return {k: counts[k] for k in ("tp", "fp", "tn", "fn")} | {
        "precision": tp / max(1, tp + counts["fp"]),
        "recall": tp / max(1, tp + counts["fn"]),
    }
