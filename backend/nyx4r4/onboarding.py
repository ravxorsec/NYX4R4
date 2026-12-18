"""Host onboarding posture checks.

When an agent enrols, the platform runs a set of deterministic checks on the
new host record. It applies safe, local fixes (asset registration and tags) and
writes a Host Onboarding Posture Report. Issues that need a human are left open
and clearly marked. The optional AI summary is never used to make a decision.
"""
from __future__ import annotations

import ipaddress
import os
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from .config import settings, settings as _settings
from .db import get_db, j, unj
from .security import audit, utcnow

_LATEST_AGENT = "0.2.0"


def _escape(value: Any) -> str:
    return str(value if value is not None else "").replace("|", "\\|").replace("\n", " ").strip()[:300]


def _version_tuple(text: str) -> tuple[int, ...]:
    nums = re.findall(r"\d+", text or "")
    return tuple(int(n) for n in nums[:3]) if nums else (0,)


def _is_public_ip(value: str) -> bool:
    try:
        addr = ipaddress.ip_address(value)
        return addr.is_global
    except ValueError:
        return False


def evaluate_host(tenant_id: str, hostname: str, agent_id: str | None = None) -> dict[str, Any]:
    """Return findings, overall severity, and safe auto-remediations for one host."""
    db = get_db()
    agent = db.one("SELECT * FROM agents WHERE tenant_id=? AND hostname=?", (tenant_id, hostname))
    asset = db.one("SELECT * FROM assets WHERE tenant_id=? AND hostname=?", (tenant_id, hostname))
    findings: list[dict[str, Any]] = []
    auto_remediated: list[dict[str, Any]] = []

    def add(check: str, severity: str, status: str, detail: str, remediation: str = "") -> None:
        findings.append({"check": check, "severity": severity, "status": status, "detail": detail,
                         "remediation": remediation})

    if not asset:
        add("asset_record", "high", "open", "No asset record exists for this host.",
            "Create the asset by re-enrolling the host.")
    else:
        tags = unj(asset["tags_json"], [])
        if not isinstance(tags, list):
            tags = []
        if "endpoint-managed" not in tags:
            tags.append("endpoint-managed")
            db.execute("UPDATE assets SET tags_json=?, updated_at=? WHERE tenant_id=? AND id=?",
                       (j(tags), utcnow(), tenant_id, asset["id"]))
            auto_remediated.append({"check": "asset_tag", "detail": "Added the endpoint-managed tag."})
            add("asset_tag", "informational", "auto_remediated", "Host was tagged as endpoint-managed.",
                "Fixed automatically by NYX4R4.")
        if not asset["site"]:
            db.execute("UPDATE assets SET site=?, updated_at=? WHERE tenant_id=? AND id=?",
                       ("auto-detected", utcnow(), tenant_id, asset["id"]))
            auto_remediated.append({"check": "site", "detail": "Filled the empty site as auto-detected."})
            add("site", "low", "auto_remediated", "Site was empty and was set to auto-detected.",
                "Fixed automatically by NYX4R4.")
        ip = str(asset["ip"] or "")
        if not ip:
            add("ip_address", "medium", "open", "The host did not report an IP address.",
                "Check the agent network configuration.")
        elif _is_public_ip(ip):
            add("ip_address", "high", "open", f"The host reports a public IP address ({ip}).",
                "Confirm the host belongs behind a NAT or firewall and add the internet tag if it is exposed.")
        elif not ipaddress.ip_address(ip).is_private:
            add("ip_address", "medium", "open", f"The host IP ({ip}) is not in a private range.",
                "Confirm the host address with the network team.")
        if asset["criticality"] in ("unknown", "", None):
            add("criticality", "medium", "open", "Asset criticality is not set.",
                "Set criticality in Assets so risk scoring is accurate.")
        tags = unj(asset["tags_json"], []) if asset else []
        if isinstance(tags, list) and ("internet" in tags or "dmz" in tags):
            add("exposure", "high" if "internet" in tags else "medium", "open",
                "Host carries an internet or DMZ exposure tag.",
                "Verify the exposed services and restrict access to the required ports.")

    if not agent:
        add("agent", "medium", "open", "No agent record exists for this host.", "Re-enrol the host agent.")
    else:
        version = str(agent["version"] or "0")
        if _version_tuple(version) < _version_tuple(_LATEST_AGENT):
            add("agent_version", "medium", "open", f"Agent version {version} is older than {_LATEST_AGENT}.",
                "Run the agent installer again to update to the current version.")
        else:
            add("agent_version", "informational", "ok", f"Agent version {version} is current.")
        policy = unj(agent["policy_json"], {})
        mode = policy.get("client_mode") if isinstance(policy, dict) else None
        if mode:
            add("client_mode", "informational", "ok", f"Client mode is {mode}.")
        if agent["status"] == "pending":
            add("agent_status", "low", "open", "Agent is still pending its first heartbeat.",
                "Start the agent service on the host.")

    open_alerts = db.one(
        "SELECT COUNT(*) c FROM alerts WHERE tenant_id=? AND entity_json LIKE ?"
        " AND status IN ('new','triaged','investigating')",
        (tenant_id, f'%"host": "{hostname}"%'))["c"]
    if open_alerts:
        add("open_alerts", "high", "open", f"{open_alerts} open alert(s) reference this host.",
            "Triage the alerts in the alert queue and start a case if needed.")
    dlp_row = db.one("SELECT value_json FROM settings WHERE tenant_id=? AND key='dlp_host_policies'", (tenant_id,))
    policies = unj(dlp_row["value_json"], []) if dlp_row else []
    host_policy = next((p for p in policies if isinstance(p, dict) and p.get("host") == hostname), None) \
        if isinstance(policies, list) else None
    if not host_policy:
        add("dlp_policy", "low", "open", "No host-based DLP policy is assigned to this host.",
            "Assign a DLP policy with monitored file types on the DLP page.")
    else:
        add("dlp_policy", "informational", "ok",
            f"DLP policy '{host_policy.get('name', 'host-policy')}' monitors: "
            f"{', '.join(host_policy.get('file_types', [])) or 'default types'}.")

    open_severe = [f for f in findings if f["status"] == "open" and f["severity"] in ("high", "critical")]
    open_any = [f for f in findings if f["status"] == "open"]
    if open_severe or len(open_any) >= 3:
        severity = "critical"
        posture = "critical"
    elif open_any:
        severity = "high" if any(f["severity"] == "high" for f in open_any) else \
            ("medium" if any(f["severity"] == "medium" for f in open_any) else "low")
        posture = "needs_attention"
    else:
        severity = "informational"
        posture = "healthy"
    return {"hostname": hostname, "agent_id": agent_id or (agent["id"] if agent else None),
            "posture": posture, "severity": severity, "critical": posture == "critical",
            "findings": findings, "auto_remediated": auto_remediated,
            "open_issues": len(open_any)}


def _render(report: dict[str, Any], tenant_id: str) -> str:
    db = get_db()
    tenant = db.one("SELECT name FROM tenants WHERE id=?", (tenant_id,)) or {"name": "unknown"}
    now = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    lines = [
        f"# Host onboarding posture report — {_escape(report['hostname'])}", "",
        f"_RAVXOR NYX4R4 · {_escape(tenant.get('name'))} · {now}_", "",
        f"- **Posture:** {report['posture'].upper()}",
        f"- **Severity:** {report['severity']}",
        f"- **Open issues:** {report['open_issues']}",
        f"- **Automatic fixes applied:** {len(report['auto_remediated'])}", "",
        "## Checks", "",
        "| Check | Severity | Status | Detail | Remediation |",
        "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {_escape(f['check'])} | {_escape(f['severity'])} | {_escape(f['status'])} | "
                     f"{_escape(f['detail'])} | {_escape(f['remediation'])} |")
    if report.get("ai_summary"):
        lines += ["", "## AI analyst summary", "", str(report["ai_summary"])]
    lines += ["", "## Next step", "",
              "Critical hosts need immediate review. Automatic fixes are already applied; "
              "open issues remain unaddressed until an owner changes them."]
    return "\n".join(lines) + "\n"


def save_report(tenant_id: str, report: dict[str, Any], actor: str = "agent") -> dict[str, Any]:
    db = get_db()
    report_id = str(uuid.uuid4())
    kind = "host_onboarding"
    out_dir = settings.data_dir / "reports"
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    safe_host = re.sub(r"[^A-Za-z0-9_.-]+", "-", report["hostname"])[:60] or "host"
    path = out_dir / f"onboarding-{safe_host}-{stamp}-{report_id[:8]}.md"
    text = _render(report, tenant_id)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.chmod(path, 0o600)
    title = f"Host onboarding posture — {report['hostname']} ({report['posture']})"
    db.execute(
        "INSERT INTO reports (id, tenant_id, kind, title, fmt, path, created_by, created_at)"
        " VALUES (?,?,?,?,?,?,?,?)",
        (report_id, tenant_id, kind, title[:200], "md", str(path), actor, utcnow()),
    )
    report = {**report, "report_id": report_id, "report_path": str(path), "markdown": text}
    audit(tenant_id, actor, "onboarding.posture",
          target=report["hostname"],
          detail={"posture": report["posture"], "open_issues": report["open_issues"],
                  "auto_remediated": len(report["auto_remediated"]), "report_id": report_id},
          outcome="warning" if report["critical"] else "success")
    return report


def triage_host(tenant_id: str, hostname: str, agent_id: str | None = None,
                actor: str = "agent") -> dict[str, Any]:
    report = evaluate_host(tenant_id, hostname, agent_id)
    return save_report(tenant_id, report, actor=actor)


def ai_triage_summary(tenant_id: str, report: dict[str, Any]) -> dict[str, Any]:
    """Add a model-written summary when a model is configured; fallback otherwise."""
    from . import ai_runtime
    context = str(report.get("markdown") or _render(report, tenant_id))[:3500]
    result = ai_runtime.run_task("report_summary", {"context": context}, model=None)
    return {"content": result.get("content", ""), "fallback": bool(result.get("fallback", True)),
            "model": result.get("model")}
