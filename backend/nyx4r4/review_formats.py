"""Read finding IDs and ratings only. Never follow paths, references or links."""

import re
from typing import Any

FORMATS = {
    "sarif": "SARIF 2.1.0 results",
    "bandit": "Bandit JSON issues",
    "semgrep": "Semgrep JSON results",
    "trivy": "Trivy JSON vulnerabilities",
    "grype": "Grype JSON matches",
    "checkov": "Checkov JSON failed checks (single report)",
    "pip_audit": "pip-audit JSON dependencies",
    "gitleaks": "Gitleaks JSON array (IDs only)",
    "npm_audit": "npm audit v2 vulnerabilities",
    "dependency_check": "Dependency-Check JSON vulnerabilities",
}


def identify(doc: Any) -> str:
    if isinstance(doc, list) and doc and isinstance(doc[0], dict):
        return "gitleaks" if {"RuleID", "Fingerprint", "File"} <= doc[0].keys() else ""
    if not isinstance(doc, dict):
        return ""
    if doc.get("version") == "2.1.0" and "runs" in doc:
        return "sarif"
    if "SchemaVersion" in doc and "Results" in doc and "ArtifactName" in doc:
        return "trivy"
    if "matches" in doc and "descriptor" in doc and "source" in doc:
        return "grype"
    if "check_type" in doc and "results" in doc and "summary" in doc:
        return "checkov"
    if "dependencies" in doc and "fixes" in doc:
        return "pip_audit"
    if "dependencies" in doc and "projectInfo" in doc and "reportSchema" in doc:
        return "dependency_check"
    if doc.get("auditReportVersion") == 2 and "vulnerabilities" in doc:
        return "npm_audit"
    rows = doc.get("results")
    if isinstance(rows, list) and rows and isinstance(rows[0], dict):
        if {"test_id", "issue_severity", "issue_text"} <= rows[0].keys():
            return "bandit"
        if {"check_id", "extra", "path"} <= rows[0].keys():
            return "semgrep"
    return ""


def rows(items):
    if not isinstance(items, list):
        raise ValueError("Expected a list of findings")
    for row in items:
        if not isinstance(row, dict):
            raise ValueError("Expected a finding object")
        yield row


def findings(tool, doc):
    if tool == "sarif":
        for run in rows(doc["runs"]):
            for r in rows(run.get("results", [])):
                # A proposed or rejected suppression is not an accepted exception.
                accepted = any(
                    item.get("status") == "accepted"
                    for item in rows(r.get("suppressions", []))
                )
                if r.get("kind", "fail") in ("fail", "review", "open") and not accepted:
                    yield r["ruleId"], r.get("level", "warning")
    elif tool == "checkov":
        for r in rows(doc["results"]["failed_checks"]):
            yield r["check_id"], r.get("severity")
    elif tool == "gitleaks":
        for r in rows(doc):
            yield r["RuleID"], "high"
    elif tool == "npm_audit":
        for name, r in doc["vulnerabilities"].items():
            yield name, r["severity"]
    elif tool == "grype":
        for r in rows(doc["matches"]):
            v = r["vulnerability"]
            yield v["id"], v["severity"]
    elif tool in ("bandit", "semgrep"):
        for r in rows(doc["results"]):
            if tool == "bandit":
                yield r["test_id"], r["issue_severity"]
            elif r["extra"].get("is_ignored") is not True:
                yield r["check_id"], r["extra"]["severity"]
    else:
        parent, child, key, rating = {
            "trivy": ("Results", "Vulnerabilities", "VulnerabilityID", "Severity"),
            "dependency_check": ("dependencies", "vulnerabilities", "name", "severity"),
            "pip_audit": ("dependencies", "vulns", "id", "severity"),
        }[tool]
        for group in rows(doc[parent]):
            for r in rows(group.get(child, [])):
                yield r[key], r.get(rating)


def extract(tool, doc, target, limit):
    if identify(doc) != tool:
        raise ValueError("Report shape does not match the selected format")
    events = []
    ratings = {
        "critical": 9,
        "high": 8,
        "error": 7,
        "medium": 5,
        "warning": 4,
        "low": 2,
    }
    for key, level in findings(tool, doc):
        if len(events) >= limit:
            raise ValueError("Too many findings. Split the report before importing")
        if (
            not isinstance(key, str)
            or not re.fullmatch(r"[\w@.:-][\w@.:/+~-]{0,179}", key)
            or ".." in key
        ):
            raise ValueError("Invalid finding identifier")
        level = str(level or "unknown").lower()
        data = {
            "tool": tool,
            "finding_id": key,
            "rating": level if level in ratings else "unrated",
            "ordinal": len(events) + 1,
        }
        if target:
            data["host"] = target
        events.append(
            {
                "source": "artifact:" + tool,
                "event_type": "scanner_finding",
                "severity": ratings.get(level, 1),
                "data": data,
            }
        )
    if not events:
        raise ValueError("No supported findings in this report")
    return events, [
        "Imported finding identifiers and ratings only. Review the original report for locations."
    ]
