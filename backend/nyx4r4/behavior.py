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


def _image(value: Any) -> str:
    # Take the basename before applying a length bound. Never match a prefix.
    if not isinstance(value, str) or len(value) > 32768:
        return ""
    return value.strip().strip('"').replace(chr(92), "/").rsplit("/", 1)[-1].lower().removesuffix(".exe")


def signals(kind: str, data: dict) -> list[str]:
    reasons = []
    if kind in (
        "process_start",
        "script_observation",
        "binary_observation",
        "sandbox_report",
    ):
        proc = data.get("process")
        nested = proc if isinstance(proc, dict) else {}
        ancestor = nested.get("parent")
        parent = _image(data.get("parent_process") or data.get("ParentImage")
                        or data.get("process.parent.name") or data.get("parent")
                        or (ancestor.get("name") if isinstance(ancestor, dict) else None))
        child = _image(nested.get("name") or data.get("process.name") or data.get("Image")
                       or data.get("image") or proc)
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
            "email_threat",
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
    ('process_start',dict(Image="pwsh.exe",ParentImage="excel.exe"),True),
    ('process_start',{"process":{"parent":{"name":"OUTLOOK.EXE"},"name":"CMD.EXE"}},True),
    ('process_start',dict(parent_process="excel.exe",process="a/"*70+"pwsh.exe"),True),
    ('process_start',dict(parent_process="excel.exe",process="a"*115+"/pwsh-helper"),False),
    ('process_start',dict(parent_process="excel.exe",process="pwsh-helper.exe"),False),
    ('email_threat',dict(novel_behavior=True),True),
    ('email_threat',dict(novel_behavior=False),False),
    ('process_start',dict(Image="print.exe",ParentImage="excel.exe"),False),
]


def evaluate() -> dict:
    counts = Counter(
        ("t" if hit == label else "f")
        + ("p" if hit else "n")
        for kind, data, label in CASES
        for hit in [bool(signals(kind, data))]
    )
    tp = counts["tp"]
    return {k: counts[k] for k in ("tp", "fp", "tn", "fn")} | {
        "precision": tp / max(1, tp + counts["fp"]),
        "recall": tp / max(1, tp + counts["fn"]),
    }
