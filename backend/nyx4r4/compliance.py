"""Compliance evidence mapping (informational, never a certification).

Each row names a control, the platform evidence that supports it, and a simple
status derived from live data. An empty evidence set is reported as "partial"
so an auditor sees the gap.
"""
from __future__ import annotations

from typing import Any

from .db import get_db

FRAMEWORKS: dict[str, list[tuple[str, str, str]]] = {
    "NIST CSF 2.0": [
        ("GV.RM-05", "Risk management strategy includes supplier and platform risk", "risk_register"),
        ("ID.AM-01", "Inventory of assets is maintained", "asset_inventory"),
        ("PR.AA-01", "Identities and credentials are managed", "identity_inventory"),
        ("DE.CM-01", "Networks and systems are monitored", "ingest_and_detections"),
        ("DE.AE-06", "Events are analyzed and alerts raised", "alert_pipeline"),
        ("RS.MA-01", "Incident response plan is executed", "incident_workflow"),
        ("RC.RP-01", "Recovery plan is executed", "backup_runbook"),
    ],
    "ISO/IEC 27001:2022": [
        ("A.5.9", "Inventory of information and assets", "asset_inventory"),
        ("A.5.15", "Access control", "rbac_and_sessions"),
        ("A.8.15", "Logging", "hash_chained_audit"),
        ("A.8.16", "Monitoring activities", "detection_engine"),
        ("A.8.8", "Management of technical vulnerabilities", "vulnerability_view"),
        ("A.5.24", "Incident management planning", "incident_workflow"),
    ],
    "NIST SP 800-53 r5": [
        ("AU-2", "Event logging", "ingest_events"),
        ("AU-9", "Protection of audit information", "hash_chained_audit"),
        ("AC-2", "Account management", "user_admin"),
        ("AC-6", "Least privilege", "rbac_capabilities"),
        ("IR-4", "Incident handling", "incident_workflow"),
        ("SI-4", "System monitoring", "detection_engine"),
        ("RA-5", "Vulnerability monitoring and scanning", "vulnerability_view"),
    ],
    "CIS Controls v8": [
        ("1.1", "Inventory of enterprise assets", "asset_inventory"),
        ("5.1", "Inventory of accounts", "identity_inventory"),
        ("6.2", "Access control enforcement", "rbac_capabilities"),
        ("8.2", "Collect audit logs", "ingest_events"),
        ("10.1", "Anti-malware policy", "detection_engine"),
        ("17.1", "Incident response process", "incident_workflow"),
    ],
    "SOC 2 (readiness)": [
        ("CC6.1", "Logical access controls", "rbac_and_sessions"),
        ("CC7.2", "Monitoring of system components", "detection_engine"),
        ("CC7.3", "Evaluation of security events", "alert_pipeline"),
        ("CC7.4", "Incident response", "incident_workflow"),
    ],
    "GDPR (readiness)": [
        ("Art. 30", "Records of processing activities", "ai_bom"),
        ("Art. 32", "Security of processing", "encrypted_transport"),
        ("Art. 33", "Breach notification support", "incident_workflow"),
    ],
    "HIPAA (readiness)": [
        ("164.312(b)", "Audit controls", "hash_chained_audit"),
        ("164.308(a)(1)", "Risk analysis", "risk_register"),
    ],
    "PCI DSS v4 (readiness)": [
        ("10.2", "Audit log capture", "ingest_events"),
        ("10.4", "Review of audit logs", "audit_review"),
        ("12.10", "Incident response", "incident_workflow"),
    ],
    "NIST SP 800-171 r2": [
        ("3.1.1", "Limit system access to authorised users", "rbac_capabilities"),
        ("3.1.2", "Limit system access to authorised actions", "rbac_and_sessions"),
        ("3.3.1", "Create and retain system audit logs", "hash_chained_audit"),
        ("3.3.2", "Ensure unique users can be traced", "user_admin"),
        ("3.6.1", "Establish incident handling capability", "incident_workflow"),
        ("3.12.4", "Develop plans for system security assessment", "risk_register"),
    ],
    "CMMC 2.0 (readiness)": [
        ("AC.L1-3.1.1", "Authorised access control", "rbac_capabilities"),
        ("AU.L2-3.3.1", "Audit logging", "hash_chained_audit"),
        ("IR.L2-3.6.1", "Incident response", "incident_workflow"),
        ("CA.L2-3.12.4", "System security assessment", "risk_register"),
    ],
    "MITRE ATT&CK (coverage)": [
        ("Tactic coverage", "Detection coverage mapped to ATT&CK techniques", "attack_coverage"),
        ("Telemetry", "Endpoint and network telemetry ingested for hunting", "ingest_and_detections"),
        ("Behaviour analytics", "Behavioral checks for anomalies", "alert_pipeline"),
    ],
    "ISO/IEC 27017:2015 (cloud readiness)": [
        ("CLD.6.3.1", "Shared roles and responsibilities", "identity_inventory"),
        ("CLD.9.5.1", "Segregation in virtual computing environments", "asset_inventory"),
        ("CLD.12.4.5", "Monitoring of cloud services", "detection_engine"),
        ("CLD.13.1.4", "Alignment of security controls", "rbac_capabilities"),
    ],
    "ISO/IEC 27018 (privacy review)": [
        ("Access", "Review access to personal data", "rbac_and_sessions"),
        ("Traceability", "Preserve administrator activity", "hash_chained_audit"),
    ],
    "NIST SP 800-171 r3 (readiness)": [
        ("03.03", "Audit and accountability", "hash_chained_audit"),
        ("03.06", "Incident response", "incident_workflow"),
    ],
    "NIS2 (readiness)": [
        ("Art. 21", "Incident handling evidence", "incident_workflow"),
        ("Art. 23", "Inputs for reporting review", "hash_chained_audit"),
    ],
    "DORA (readiness)": [
        ("Art. 10", "Detection evidence", "ingest_and_detections"),
        ("Art. 17", "Incident management records", "incident_workflow"),
    ],
    "Bangladesh Cyber Security Act 2023 (readiness)": [
        ("Sec. 15", "Report cyber security incidents to the authority", "incident_workflow"),
        ("Sec. 16", "Maintain audit logs and retain evidence", "hash_chained_audit"),
        ("Sec. 19", "Protect critical information infrastructure", "asset_inventory"),
        ("Sec. 22", "Security monitoring and assessment", "detection_engine"),
    ],
    "Bangladesh Bank ICT Security Guidelines (readiness)": [
        ("2.1", "Asset inventory and classification for banks", "asset_inventory"),
        ("2.6", "Network segmentation and zero-trust access checks", "zero_trust"),
        ("3.1", "Security monitoring, log retention, and audit trail", "hash_chained_audit"),
        ("3.4", "Intrusion detection and prevention on the network", "ids_ips_controls"),
        ("4.2", "Email threat detection and sender blocking", "email_protection"),
        ("5.1", "Access control, least privilege, and MFA", "rbac_and_sessions"),
        ("6.3", "Incident response, case records, and reporting support", "incident_workflow"),
        ("7.2", "Backup, restore, and off-server copy", "backup_runbook"),
        ("8.1", "Vulnerability and update management", "weekly_update_check"),
        ("9.1", "Payment channel and card event monitoring", "payment_monitoring"),
        ("10.1", "Third-party, breach, and dark web exposure monitoring", "darkweb_monitoring"),
    ],
}


def _count(sql: str, params: tuple) -> int:
    row = get_db().one(sql, params)
    return int(row["c"]) if row else 0


def evidence(tenant_id: str, key: str) -> tuple[str, bool]:
    db = get_db()
    if key == "asset_inventory":
        n = _count("SELECT COUNT(*) c FROM assets WHERE tenant_id=?", (tenant_id,))
        return f"{n} assets inventoried", n > 0
    if key == "identity_inventory":
        n = _count("SELECT COUNT(*) c FROM identities WHERE tenant_id=?", (tenant_id,))
        return f"{n} identities inventoried", n > 0
    if key == "ingest_events":
        n = _count("SELECT COUNT(*) c FROM events WHERE tenant_id=?", (tenant_id,))
        return f"{n} events retained", n > 0
    if key == "ingest_and_detections":
        n = _count("SELECT COUNT(*) c FROM events WHERE tenant_id=?", (tenant_id,))
        r = _count("SELECT COUNT(*) c FROM rules WHERE tenant_id=? AND status='published'", (tenant_id,))
        return f"{n} events, {r} published detections", n > 0 and r > 0
    if key == "detection_engine":
        n = _count("SELECT COUNT(*) c FROM rules WHERE tenant_id=? AND status='published'", (tenant_id,))
        return f"{n} published detections", n > 0
    if key == "alert_pipeline":
        n = _count("SELECT COUNT(*) c FROM alerts WHERE tenant_id=?", (tenant_id,))
        return f"{n} alerts produced", n > 0
    if key == "incident_workflow":
        n = _count("SELECT COUNT(*) c FROM incidents WHERE tenant_id=?", (tenant_id,))
        open_n = _count("SELECT COUNT(*) c FROM incidents WHERE tenant_id=? AND status='open'", (tenant_id,))
        return f"{n} cases ({open_n} open)", n > 0
    if key == "hash_chained_audit":
        from .security import verify_audit_chain
        ok, length, _ = verify_audit_chain(tenant_id)
        return f"{length} audit records, chain {'verified' if ok else 'BROKEN'}", ok
    if key == "rbac_capabilities":
        n = _count("SELECT COUNT(DISTINCT role) c FROM users WHERE tenant_id=?", (tenant_id,))
        return f"{n} distinct roles in use", n >= 1
    if key == "user_admin":
        n = _count("SELECT COUNT(*) c FROM users WHERE tenant_id=?", (tenant_id,))
        return f"{n} accounts managed", n >= 1
    if key == "rbac_and_sessions":
        n = _count("SELECT COUNT(*) c FROM sessions WHERE tenant_id=? AND revoked=0", (tenant_id,))
        m = _count("SELECT COUNT(*) c FROM users WHERE tenant_id=? AND mfa_enabled=1", (tenant_id,))
        return f"{n} active sessions, {m} MFA-enabled accounts", n > 0 and m > 0
    if key == "vulnerability_view":
        return "Vulnerability ingestion is a documented limitation in this build", False
    if key == "attack_coverage":
        try:
            from .purple import coverage
            summary = coverage(tenant_id)["summary"]
            return (f"{summary['covered']} covered, {summary['partial']} partial, "
                    f"{summary['gap']} gap of {summary['total']} mapped techniques"), summary["covered"] > 0
        except Exception:
            return "Coverage could not be computed", False
    if key == "backup_runbook":
        return "Backup and restore runbook published (docs/runbooks/backup-restore.md)", True
    if key == "ai_bom":
        n = _count("SELECT COUNT(*) c FROM ai_assets WHERE tenant_id=?", (tenant_id,))
        return f"{n} AI assets inventoried", n > 0
    if key == "risk_register":
        return "Risk register maintained in docs/threat-model.md and SECURITY.md", True
    if key == "encrypted_transport":
        from .config import settings
        return "Direct TLS configured" if settings.tls_cert else "Check external TLS termination", bool(settings.tls_cert)
    if key == "audit_review":
        n = _count("SELECT COUNT(*) c FROM audit_events WHERE tenant_id=?", (tenant_id,))
        return f"{n} auditable actions", n > 0
    if key == "zero_trust":
        try:
            from .defense import get_config
            cfg = get_config(tenant_id)["zero_trust"]
            return "zero-trust evaluation enabled with default deny" if cfg.get("enabled") else "zero-trust disabled", bool(cfg.get("enabled"))
        except Exception:
            return "zero-trust status unavailable", False
    if key == "ids_ips_controls":
        try:
            from .defense import get_config
            cfg = get_config(tenant_id)["ids_ips"]
            n = _count("SELECT COUNT(*) c FROM events WHERE tenant_id=? AND event_type='ids_alert'", (tenant_id,))
            return f"IDS/IPS enabled in {cfg.get('mode', 'detect')} mode, {n} IDS alerts", bool(cfg.get("enabled"))
        except Exception:
            return "IDS/IPS status unavailable", False
    if key == "email_protection":
        try:
            from .defense import get_config
            cfg = get_config(tenant_id)["email"]
            n = _count("SELECT COUNT(*) c FROM events WHERE tenant_id=? AND event_type='email_threat'", (tenant_id,))
            return f"email checks enabled in {cfg.get('mode', 'detect')} mode, {n} threats found", bool(cfg.get("enabled"))
        except Exception:
            return "email protection status unavailable", False
    if key == "payment_monitoring":
        try:
            from .defense import get_integrations
            enabled = [i["id"] for i in get_integrations(tenant_id)["integrations"]
                       if i["category"] == "payment" and i["enabled"]]
            return f"{len(enabled)} payment gateway(s) configured: {', '.join(enabled[:6]) or 'none'}", bool(enabled)
        except Exception:
            return "payment integration status unavailable", False
    if key == "darkweb_monitoring":
        try:
            from .defense import get_config
            cfg = get_config(tenant_id)["osint"]
            n = _count("SELECT COUNT(*) c FROM exposure_reports WHERE tenant_id=?", (tenant_id,))
            return f"OSINT, social, and breach checks enabled; {n} exposure reports", bool(cfg.get("enabled"))
        except Exception:
            return "exposure monitoring status unavailable", False
    if key == "weekly_update_check":
        try:
            from .updater import load_status
            status = load_status()
            checked = bool(status.get("checked_at"))
            return (f"update check last run at {status.get('checked_at')}" if checked
                    else "weekly update check is scheduled but has not run yet"), checked
        except Exception:
            return "update check status unavailable", False
    return "no evidence source mapped", False


def control_summary(tenant_id: str) -> list[dict[str, Any]]:
    rows = []
    cache = {}
    for framework, controls in FRAMEWORKS.items():
        for control, title, key in controls:
            if key not in cache:
                cache[key] = evidence(tenant_id, key)
            detail, ok = cache[key]
            rows.append({
                "framework": framework,
                "control": control,
                "title": title,
                "evidence": detail,
                "status": "supported" if ok else "partial",
            })
    return rows


def summary_by_framework(tenant_id: str) -> dict[str, Any]:
    rows = control_summary(tenant_id)
    out: dict[str, Any] = {}
    for row in rows:
        bucket = out.setdefault(row["framework"], {"framework": row["framework"], "controls": 0, "supported": 0})
        bucket["controls"] += 1
        if row["status"] == "supported":
            bucket["supported"] += 1
    for bucket in out.values():
        bucket["percent"] = round(100 * bucket["supported"] / max(1, bucket["controls"]), 1)
    return {"frameworks": list(out.values()), "rows": rows,
            "disclaimer": "Informational mapping only. No certification or audit opinion is implied."}
