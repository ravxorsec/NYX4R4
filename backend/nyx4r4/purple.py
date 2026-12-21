"""Detection coverage and local validation planning.

Honest boundary: NYXARA plans and scores emulation; it does not execute
offensive techniques itself in this build. Planning output is a reviewed
checklist with detection hooks, so a human operator runs it inside an approved
test window using their own tooling.
"""
from __future__ import annotations

import json
from pathlib import Path
from hashlib import sha256
from typing import Any

from .db import get_db, unj

# Safe, non-destructive techniques only, with what evidence makes them "covered".
CATALOG: list[dict[str, Any]] = [
    {"id": "T1059.004", "name": "Command and Scripting Interpreter: Unix Shell",
     "safe": "Echo a marker string to a temporary file and delete it.",
     "expect": "Process creation with the shell as parent and short-lived child.", "tactic": "Execution"},
    {"id": "T1059.001", "name": "PowerShell", "safe": "Run a signed, non-destructive PowerShell activity string.",
     "expect": "PowerShell process with encoded or unusual arguments.", "tactic": "Execution"},
    {"id": "T1053.003", "name": "Scheduled Task/Job: Cron",
     "safe": "Create a disabled cron entry in a lab container and remove it.",
     "expect": "File writes under /etc/cron.d and crontab edits.", "tactic": "Persistence"},
    {"id": "T1543.002", "name": "Systemd Service", "safe": "Copy a unit file to a lab path without enabling it.",
     "expect": "New .service files in standard unit directories.", "tactic": "Persistence"},
    {"id": "T1136.001", "name": "Create Local Account", "safe": "Create and delete a throwaway account on an approved host.",
     "expect": "useradd/usermod and account-created events.", "tactic": "Persistence"},
    {"id": "T1098", "name": "Account Manipulation", "safe": "Add and remove a test group membership.",
     "expect": "Identity change audit entries and elevated group joins.", "tactic": "Persistence"},
    {"id": "T1078", "name": "Valid Accounts", "safe": "Log in from a second approved source IP.",
     "expect": "Authentication success from a new source with no MFA anomaly.", "tactic": "Defense Evasion"},
    {"id": "T1110.003", "name": "Password Spraying", "safe": "Three failed logins against a canary account only.",
     "expect": "Repeated authentication failures across accounts in a short window.", "tactic": "Credential Access"},
    {"id": "T1552.001", "name": "Credentials in Files", "safe": "Place a canary credential file and read it.",
     "expect": "Access to honeytoken file paths.", "tactic": "Credential Access"},
    {"id": "T1555", "name": "Credentials from Password Stores", "safe": "Touch a canary keyring path without reading data.",
     "expect": "Read attempts on browser or keychain store paths.", "tactic": "Credential Access"},
    {"id": "T1046", "name": "Network Service Discovery", "safe": "Scan a bounded, approved lab range with a low rate.",
     "expect": "Fan-out connection attempts from one host.", "tactic": "Discovery"},
    {"id": "T1018", "name": "Remote System Discovery", "safe": "Resolve three approved hostnames.",
     "expect": "DNS bursts for internal host naming patterns.", "tactic": "Discovery"},
    {"id": "T1021.004", "name": "Remote Services: SSH", "safe": "Connect to an approved lab host with test keys.",
     "expect": "SSH session to an unusual target or at an unusual time.", "tactic": "Lateral Movement"},
    {"id": "T1570", "name": "Lateral Tool Transfer", "safe": "Move a benign file between two lab hosts.",
     "expect": "Internal SMB/SSH file transfer to a peer host.", "tactic": "Lateral Movement"},
    {"id": "T1071.001", "name": "Application Layer Protocol: Web",
     "safe": "Send a beacon-shaped request to a Ravxor-controlled test endpoint.",
     "expect": "Periodic small HTTPS callbacks with consistent jitter.", "tactic": "Command and Control"},
    {"id": "T1568.002", "name": "Domain Generation Algorithms", "safe": "Resolve synthetic NXDOMAIN names at low volume.",
     "expect": "High NXDOMAIN ratio for one host.", "tactic": "Command and Control"},
    {"id": "T1048", "name": "Exfiltration Over Alternative Protocol",
     "safe": "Transfer a synthetic 1 MB marker file to a test receiver.",
     "expect": "Outbound transfer volume above baseline.", "tactic": "Exfiltration"},
    {"id": "T1567.002", "name": "Exfiltration to Cloud Storage",
     "safe": "Upload a synthetic file to a test bucket you own.",
     "expect": "First-seen cloud storage destination for a host.", "tactic": "Exfiltration"},
    {"id": "T1485", "name": "Data Destruction", "safe": "Simulate a delete API call against synthetic data only.",
     "expect": "Mass delete operations against protected paths.", "tactic": "Impact"},
    {"id": "T1486", "name": "Data Encrypted for Impact", "safe": "Encrypt a synthetic test file with a known test key.",
     "expect": "Rapid file rename/extension change pattern.", "tactic": "Impact"},
    {"id": "T1195.002", "name": "Compromise Software Supply Chain",
     "safe": "Build a test package in an isolated registry with a mismatched signer.",
     "expect": "Unsigned or unexpectedly signed artifact.", "tactic": "Initial Access"},
    {"id": "T1566.001", "name": "Spearphishing Attachment",
     "safe": "Send a consented internal simulation email with a benign marker.",
     "expect": "Reported phish or mail gateway detection.", "tactic": "Initial Access"},
    {"id": "T1528", "name": "Steal Application Access Token",
     "safe": "Present an expired canary token to the API and record the rejection.",
     "expect": "Token replay attempt with an invalid or revoked token.", "tactic": "Credential Access"},
    {"id": "T1656", "name": "Impersonation", "safe": "Use a display-name change on a test account.",
     "expect": "Identity profile changes near privilege operations.", "tactic": "Defense Evasion"},
]

# Preserve historical checklist IDs. Additional entries describe a local
# example, without importing external procedures or assuming sensor coverage.
_examples = Path(__file__).resolve().parents[2] / "detections" / "coverage.json"
if _examples.is_file():
    _existing = {row["id"] for row in CATALOG}
    for _tid, _item in json.loads(_examples.read_text(encoding="utf-8")).items():
        if _tid not in _existing:
            CATALOG.append({
                "id": _tid, "name": _item["name"], "tactic": _item["tactic"],
                "safe": f"Review the synthetic replay for {_item['example']} in Detection studio.",
                "expect": "Confirm the positive example matches and the negative controls remain quiet.",
            })

CATALOG_INDEX = {t["id"]: t for t in CATALOG}


def coverage(tenant_id: str) -> dict[str, Any]:
    db = get_db()
    rules = db.query("SELECT rule_key, yaml, attack_json, status FROM rules WHERE tenant_id=? AND status='published'",
                     (tenant_id,))
    by_technique: dict[str, list[str]] = {}
    for rule in rules:
        for technique in unj(rule["attack_json"], []):
            by_technique.setdefault(str(technique), []).append(rule["rule_key"])
    from .replay import bundled
    evidence = bundled()
    tested = set()
    for row in rules:
        result = evidence.get(row["rule_key"])
        if (result and result["digest"] == sha256(row["yaml"].encode()).hexdigest()
                and result["precision"] == result["recall"] == 1):
            tested.add(row["rule_key"])
    techniques = []
    for item in CATALOG:
        mapped = sorted(set(by_technique.get(item["id"], [])))
        if not mapped:
            status = "gap"
        elif tested.intersection(mapped):
            status = "covered"
        else:
            status = "partial"
        techniques.append({**item, "rules": mapped, "status": status})
    summary: dict[str, float] = {
        "total": len(techniques),
        "covered": sum(1 for t in techniques if t["status"] == "covered"),
        "partial": sum(1 for t in techniques if t["status"] == "partial"),
        "gap": sum(1 for t in techniques if t["status"] == "gap"),
    }
    summary["coverage_percent"] = round(100.0 * summary["covered"] / max(1, summary["total"]), 1)
    return {"techniques": techniques, "summary": summary,
            "note": "Covered requires a published rule with a matching synthetic replay. Partial means mapped without matching evidence. This catalog is a subset of ATT&CK."}


def plan(tenant_id: str, technique_ids: list[str], *, authorized_scope: str | None) -> dict[str, Any]:
    """Build a reviewed, non-executing emulation plan."""
    if not isinstance(authorized_scope, str) or not authorized_scope.strip() or len(authorized_scope) > 1024:
        raise PermissionError("A bounded, authorized validation scope is required")
    unknown = [t for t in technique_ids if t not in CATALOG_INDEX]
    if unknown:
        raise ValueError(f"unknown technique(s): {', '.join(unknown)}")
    cov = coverage(tenant_id)
    status = {t["id"]: t for t in cov["techniques"]}
    steps = []
    for tid in technique_ids:
        item = CATALOG_INDEX[tid]
        mapping = status.get(tid, {})
        steps.append({
            "technique": tid, "name": item["name"], "tactic": item["tactic"],
            "safe_action": item["safe"], "expected_telemetry": item["expect"],
            "detections": mapping.get("rules", []), "coverage": mapping.get("status", "gap"),
            "precheck": "Confirm the target is in the approved scope and has an enrolled agent.",
            "cleanup": "Remove any test artifact and record the result.",
        })
    return {
        "tenant": tenant_id,
        "scope": authorized_scope,
        "mode": "validation",
        "executes_anything": False,
        "steps": steps,
        "safety": [
            "No step is destructive; any step touching data uses synthetic files only.",
            "Operator must verify each target is inside the written scope.",
            "Stop immediately if a production service degrades.",
            "Log the outcome in the case so coverage records stay truthful.",
        ],
    }
