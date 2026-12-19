"""Reporting: deterministic reports from platform data in Markdown, HTML, JSON, CSV.

Reports never invent findings. If there is no data for a section they say so.
"""
from __future__ import annotations

import csv
import html
import io
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import settings
from .db import get_db, unj
from .security import audit, utcnow

DEFAULT_TITLES = {
    "posture": "Security posture summary",
    "incident": "Incident report",
    "purple_coverage": "Purple-team coverage report",
    "ai_security": "AI and MCP security report",
    "compliance": "Compliance evidence summary",
    "audit": "Audit trail extract",
    "executive": "Executive SOC briefing",
    "soc_shift": "SOC shift handover",
    "host_onboarding": "Host onboarding posture reports",
    "network": "Network monitoring summary",
}


def _md_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    text = text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    return text.replace("|", "\\|")


def _table(rows: list[dict[str, Any]], columns: list[str]) -> str:
    if not rows:
        return "_No records._\n"
    out = ["| " + " | ".join(columns) + " |", "|" + "|".join(["---"] * len(columns)) + "|"]
    for row in rows:
        out.append("| " + " | ".join(_md_cell(row.get(c, "")) for c in columns) + " |")
    return "\n".join(out) + "\n"


def build(tenant_id: str, kind: str) -> dict[str, Any]:
    db = get_db()
    tenant = db.one("SELECT * FROM tenants WHERE id=?", (tenant_id,)) or {"name": "unknown"}
    now = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    sections: list[tuple[str, str]] = []

    alerts = db.query(
        "SELECT severity, status, rule_key, title, risk_score, count, first_seen, last_seen"
        " FROM alerts WHERE tenant_id=? ORDER BY last_seen DESC LIMIT 50", (tenant_id,))
    incidents = db.query(
        "SELECT case_no, title, severity, status, assignee, created_at, sla_due FROM incidents"
        " WHERE tenant_id=? ORDER BY created_at DESC LIMIT 50", (tenant_id,))
    counts = db.required("SELECT COUNT(*) c FROM events WHERE tenant_id=?", (tenant_id,)) or {"c": 0}

    if kind in ("posture", "incident", "compliance", "audit", "executive", "soc_shift", "host_onboarding", "network"):
        sections.append(("Scope and data", (
            f"Tenant: **{tenant.get('name')}**. Generated {now}. "
            f"Events retained in this store: {counts['c']}. Alerts listed: {len(alerts)}. "
            "Data reflects the local single-node store only.\n")))
        sections.append(("Alerts", _table(alerts, ["severity", "status", "title", "risk_score", "count", "last_seen"])))

    if kind in ("posture", "incident", "executive", "soc_shift"):
        sections.append(("Open incidents", _table(incidents, ["case_no", "title", "severity", "status", "assignee"])))
        agents = db.query("SELECT hostname, version, health AS status, last_seen FROM agent_health WHERE tenant_id=?", (tenant_id,))
        sections.append(("Agent fleet", _table(agents, ["hostname", "version", "status", "last_seen"])))
        if kind in ("executive", "soc_shift"):
            by_sev = db.query(
                "SELECT severity, COUNT(*) c FROM alerts WHERE tenant_id=? AND status IN ('new','triaged','investigating')"
                " GROUP BY severity ORDER BY c DESC", (tenant_id,))
            sections.append(("Open alerts by severity", _table(by_sev, ["severity", "c"])))
            top = db.query(
                "SELECT title, severity, risk_score, status, assignee, last_seen FROM alerts WHERE tenant_id=?"
                " AND status IN ('new','triaged','investigating') ORDER BY risk_score DESC LIMIT 15", (tenant_id,))
            sections.append(("Top open risks", _table(top, ["title", "severity", "risk_score", "status", "assignee", "last_seen"])))
        risks = db.required(
            "SELECT COALESCE(AVG(risk_score),0) avg_risk, COUNT(*) c FROM alerts WHERE tenant_id=?"
            " AND status IN ('new','triaged','investigating')", (tenant_id,))
        sections.append(("Risk posture", (
            f"Mean risk of open alerts: **{risks['avg_risk']:.1f}/100** across {risks['c']} open alerts.\n")))

    if kind == "host_onboarding":
        rows = db.query(
            "SELECT title, fmt, created_by, created_at FROM reports WHERE tenant_id=? AND kind='host_onboarding'"
            " ORDER BY created_at DESC LIMIT 200", (tenant_id,))
        ctx = db.query(
            "SELECT hostname, site, ip, criticality FROM assets WHERE tenant_id=?"
            " AND json_extract(tags_json, '$') LIKE '%endpoint-managed%' ORDER BY hostname LIMIT 200",
            (tenant_id,))
        sections.append(("Onboarded hosts", _table(ctx, ["hostname", "site", "ip", "criticality"])))
        sections.append(("Posture reports", _table(rows, ["title", "fmt", "created_by", "created_at"])))

    if kind == "network":
        flows = db.query(
            "SELECT ts, source, event_type, category, severity, raw_json FROM events WHERE tenant_id=?"
            " AND (event_type LIKE 'network%' OR event_type LIKE 'flow%' OR category='network')"
            " ORDER BY id DESC LIMIT 100", (tenant_id,))
        simple = [{"ts": f["ts"], "source": f["source"], "event_type": f["event_type"],
                   "severity": f["severity"]} for f in flows]
        sections.append(("Recent network telemetry", _table(simple, ["ts", "source", "event_type", "severity"])))
        hits = db.query(
            "SELECT ts, raw_json FROM events WHERE tenant_id=? AND event_type='honeypot_hit'"
            " ORDER BY id DESC LIMIT 50", (tenant_id,))
        sections.append(("Honeypot interactions", _table(
            [{"ts": h["ts"], "path": unj(h["raw_json"], {}).get("path", "")} for h in hits], ["ts", "path"])))

    if kind == "purple_coverage":
        from .purple import coverage
        cov = coverage(tenant_id)
        rows = [{"technique": c["id"], "name": c["name"], "status": c["status"],
                 "rules": ", ".join(c["rules"])} for c in cov["techniques"]]
        sections.append(("Coverage summary", (
            f"Covered: **{cov['summary']['covered']}**, partial: **{cov['summary']['partial']}**, "
            f"gap: **{cov['summary']['gap']}** of {cov['summary']['total']} mapped techniques. "
            "Coverage means a published rule maps to the technique; it is not proof of detection.\n")))
        sections.append(("Technique detail", _table(rows, ["technique", "name", "status", "rules"])))

    if kind == "ai_security":
        assets = db.query("SELECT kind, name, provider, model, owner, status FROM ai_assets WHERE tenant_id=?",
                          (tenant_id,))
        calls = db.query(
            "SELECT agent_name, model, tool, mcp_server, verdict, risk, created_at FROM ai_calls"
            " WHERE tenant_id=? ORDER BY created_at DESC LIMIT 50", (tenant_id,))
        shadow = db.required("SELECT COUNT(*) c FROM ai_assets WHERE tenant_id=? AND status='shadow'", (tenant_id,))
        sections.append(("AI-BOM", _table(assets, ["kind", "name", "provider", "model", "owner", "status"])))
        sections.append(("Agent calls", _table(calls, ["agent_name", "model", "tool", "verdict", "risk", "created_at"])))
        sections.append(("Shadow AI", f"Shadow AI assets recorded: **{shadow['c']}**.\n"))

    if kind == "compliance":
        from .compliance import control_summary
        summary = control_summary(tenant_id)
        sections.append(("Control evidence", (
            "Mappings below are informational evidence aids, not certifications.\n\n"
            + _table(summary, ["framework", "control", "evidence", "status"]))))

    if kind == "audit":
        events = db.query(
            "SELECT ts, actor, action, target, outcome FROM audit_events WHERE tenant_id=? ORDER BY id DESC LIMIT 200",
            (tenant_id,))
        sections.append(("Audit events", _table(events, ["ts", "actor", "action", "target", "outcome"])))
        from .security import verify_audit_chain
        ok, length, _ = verify_audit_chain(tenant_id)
        sections.append(("Chain integrity", f"Hash chain verified: **{'yes' if ok else 'NO'}** ({length} records).\n"))

    if not sections:
        sections.append(("Report", f"Unknown report kind '{kind}'.\n"))

    lines = [f"# {DEFAULT_TITLES.get(kind, kind)}", "", f"_RAVXOR NYXARA · {tenant.get('name')} · {now}_", ""]
    for title, body in sections:
        lines += [f"## {title}", "", body.strip(), ""]
    lines += ["---", "", "Generated by RAVXOR NYXARA. Residual risk: findings depend on deployed sensors, "
              "retention, and configuration. No certification is implied."]
    markdown = "\n".join(lines)
    return {"kind": kind, "title": DEFAULT_TITLES.get(kind, kind), "markdown": markdown,
            "sections": [s[0] for s in sections], "rows": {"alerts": alerts, "incidents": incidents}}


def md_to_html(md: str, title: str) -> str:
    out: list[str] = []
    in_table = False
    for line in md.splitlines():
        if line.startswith("| "):
            cells = [c.strip().replace("\\|", "|") for c in line.strip().strip("|").split("|")]
            if set("".join(cells)) <= set("-"):
                continue
            tag = "th" if not in_table else "td"
            if not in_table:
                out.append("<table><thead><tr>")
            out.append("".join(f"<{tag}>{html.escape(c)}</{tag}>" for c in cells) +
                       ("</tr></thead><tbody>" if not in_table else "</tr>"))
            in_table = True
            continue
        if in_table:
            out.append("</tbody></table>")
            in_table = False
        if line.startswith("# "):
            out.append(f"<h1>{html.escape(line[2:])}</h1>")
        elif line.startswith("## "):
            out.append(f"<h2>{html.escape(line[3:])}</h2>")
        elif line.startswith("- "):
            out.append(f"<li>{html.escape(line[2:])}</li>")
        elif line.strip() == "---":
            out.append("<hr>")
        elif line.strip():
            escaped = html.escape(line)
            escaped = escaped.replace("**", "<strong>", 1).replace("**", "</strong>", 1)
            out.append(f"<p>{escaped}</p>")
    if in_table:
        out.append("</tbody></table>")
    body = "\n".join(out)
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{html.escape(title)}</title>
<style>body{{background:#0b0f14;color:#dbe7f2;font:15px/1.6 system-ui,sans-serif;max-width:960px;margin:40px auto;padding:0 20px}}
h1,h2{{color:#66e0ff}}table{{border-collapse:collapse;width:100%;margin:12px 0}}
th,td{{border:1px solid #1e2a38;padding:6px 8px;text-align:left;font-size:13px}}th{{background:#111a24}}
hr{{border:0;border-top:1px solid #1e2a38;margin:24px 0}}code{{color:#b18cff}}</style></head>
<body>{body}</body></html>"""


def _csv_safe(value: Any) -> Any:
    if isinstance(value, str) and value and value[0] in "=+-@\t\r":
        return "'" + value
    return value


def to_csv(sections: dict[str, Any]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    for name, rows in sections.items():
        writer.writerow([f"# {name}"])
        if rows:
            writer.writerow(list(rows[0].keys()))
            for row in rows:
                writer.writerow([_csv_safe(row.get(k, "")) for k in rows[0].keys()])
    return buf.getvalue()


ALLOWED_KINDS = ("posture", "incident", "purple_coverage", "ai_security", "compliance", "audit",
                 "executive", "soc_shift", "host_onboarding", "network")
ALLOWED_FORMATS = ("markdown", "html", "json", "csv")


def generate(tenant_id: str, kind: str, *, actor: str, fmt: str = "markdown") -> dict[str, Any]:
    if kind not in ALLOWED_KINDS:
        raise ValueError(f"unknown report kind '{kind}'")
    if fmt not in ALLOWED_FORMATS:
        raise ValueError(f"unknown report format '{fmt}'")
    report = build(tenant_id, kind)
    report_id = str(uuid.uuid4())
    out_dir = settings.data_dir / "reports"
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    if fmt == "html":
        content = md_to_html(report["markdown"], report["title"])
        ext = "html"
    elif fmt == "json":
        content = __import__("json").dumps({"report": report["kind"], "title": report["title"],
                                            "generated": utcnow(), "markdown": report["markdown"],
                                            "rows": report["rows"]}, indent=2)
        ext = "json"
    elif fmt == "csv":
        content = to_csv(report["rows"])
        ext = "csv"
    else:
        content = report["markdown"]
        ext = "md"
    path = out_dir / f"{kind}-{stamp}-{report_id[:8]}.{ext}"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(content)
    os.chmod(path, 0o600)
    db = get_db()
    db.execute(
        "INSERT INTO reports (id, tenant_id, kind, title, fmt, path, created_by, created_at)"
        " VALUES (?,?,?,?,?,?,?,?)",
        (report_id, tenant_id, kind, report["title"], ext, str(path), actor, utcnow()),
    )
    audit(tenant_id, actor, "report.generate", target=report_id, detail={"kind": kind, "format": ext})
    return {"id": report_id, "kind": kind, "title": report["title"], "format": ext,
            "path": str(path), "content": content, "markdown": report["markdown"]}


def read_report(tenant_id: str, report_id: str) -> dict[str, Any] | None:
    db = get_db()
    row = db.one("SELECT * FROM reports WHERE tenant_id=? AND id=?", (tenant_id, report_id))
    if not row:
        return None
    path = Path(row["path"])
    content = path.read_text(encoding="utf-8") if path.exists() else ""
    return {**row, "content": content}
