"""Built-in lightweight web honeypot with selectable scenarios and geo context.

Single-tenant HTTP decoys send accepted interactions to the normal detection
pipeline. Response policy and safety limits govern local blocks and cases.

Scenario data is fake. The organization, city, and country fields fill the
templates so a decoy fits the business and location where it is deployed.
"""
from __future__ import annotations

import html
import threading
import time
from typing import Any

from .db import get_db, j, unj
from .security import audit, utcnow

SCENARIOS: dict[str, dict[str, Any]] = {
    "bangladesh": {
        "label": "Regional textile business",
        "geo": {"country": "Bangladesh", "city": "Dhaka", "currency": "BDT"},
        "organization": "Padma Textiles Ltd",
        "decoys": [
            {"path": "dhaka-hr/payroll-2026.xlsx", "title": "Dhaka HR payroll export 2026",
             "description": "Fake payroll spreadsheet for {org}, {city}.",
             "fake_data": {"company": "{org}", "staff": 214, "file": "Dhaka_HR_Payroll_2026.xlsx",
                           "amount_bdt": 18200000}},
            {"path": "finance/bkash-settlement.csv", "title": "bKash settlement report",
             "description": "Fake mobile-wallet settlement file.",
             "fake_data": {"merchant": "{org}", "gateway": "bKash", "file": "bkash_settlement_2026_03.csv",
                           "rows": [{"trx": "BKS-DHKA-0000001", "amount_bdt": 12500}]}},
            {"path": "finance/nagad-merchant-export.pdf", "title": "Nagad merchant export",
             "description": "Fake merchant payout export.",
             "fake_data": {"merchant": "{org}", "gateway": "Nagad", "file": "nagad_merchant_export.pdf",
                           "payout_bdt": 734000}},
            {"path": "hr/employee-details.html", "title": "{city} office employee directory",
             "description": "Fake HR directory with example names and example-format contacts.",
             "fake_data": {"office": "Gulshan, {city}", "employees": [
                 {"name": "Rakib Hasan", "role": "Finance Officer", "email": "rakib.hasan@padma-textiles.example"},
                 {"name": "Nusrat Jahan", "role": "HR Manager", "email": "nusrat.jahan@padma-textiles.example"},
                 {"name": "Tanvir Ahmed", "role": "IT Support", "email": "tanvir.ahmed@padma-textiles.example"}]}},
            {"path": "it/vpn-config.ovpn", "title": "{city} branch VPN profile",
             "description": "Fake VPN profile for a branch office.",
             "fake_data": {"office": "{city} Branch", "vpn": "vpn-dhaka.padma-textiles.example",
                           "config": "client\ndev tun\nremote vpn-dhaka.invalid 1194 udp"}},
            {"path": "customs/manifest-bangladesh.pdf", "title": "Bangladesh customs manifest",
             "description": "Fake customs shipment manifest.",
             "fake_data": {"port": "Chattogram", "file": "bangladesh_customs_manifest.pdf",
                           "shipment": "FAKE-DHK-2026-0042"}},
        ],
    },
    "banking": {
        "label": "Bank / financial institution",
        "geo": {"country": "Global", "city": "Head Office", "currency": "USD"},
        "organization": "Meghna Bank Ltd",
        "decoys": [
            {"path": "core/gl-reconciliation-jan.xlsx", "title": "General ledger reconciliation",
             "description": "Fake core banking export.",
             "fake_data": {"bank": "{org}", "branch": "{city} Main", "file": "gl_reconciliation.xlsx",
                           "rows": 4820}},
            {"path": "swift/mt103-outgoing.json", "title": "SWIFT MT103 outgoing messages",
             "description": "Fake SWIFT message archive.",
             "fake_data": {"bank": "{org}", "message": "MT103", "file": "mt103_fake.json", "count": 37}},
            {"path": "cards/visa-settlement.csv", "title": "Card settlement report",
             "description": "Fake card scheme settlement file.",
             "fake_data": {"bank": "{org}", "scheme": "VISA", "file": "visa_settlement_fake.csv",
                           "amount": 4512000}},
            {"path": "kyc/account-openings-2026.pdf", "title": "Account opening KYC list",
             "description": "Fake KYC export with example records.",
             "fake_data": {"bank": "{org}", "accounts": 128, "file": "kyc_openings_fake.pdf"}},
            {"path": "hr/staff-mobile-directory.html", "title": "Bank staff directory",
             "description": "Fake staff list with example-format contacts.",
             "fake_data": {"office": "{city}", "staff": 340, "file": "staff_directory_fake.html"}},
            {"path": "it/nrb-atm-config.bak", "title": "ATM switch backup",
             "description": "Fake backup file for an ATM switch.",
             "fake_data": {"bank": "{org}", "host": "atm-switch-fake.invalid", "file": "atm_config.bak"}},
        ],
    },
    "retail": {
        "label": "Retail / e-commerce",
        "geo": {"country": "Global", "city": "Head Office", "currency": "USD"},
        "organization": "Shurjo Retail",
        "decoys": [
            {"path": "sales/order-export-2026.csv", "title": "Customer order export",
             "description": "Fake sales order file.",
             "fake_data": {"store": "{org}", "file": "orders_fake.csv", "orders": 9420}},
            {"path": "customers/crm-database.sql", "title": "CRM database dump",
             "description": "Fake customer database backup.",
             "fake_data": {"store": "{org}", "file": "crm_fake.sql", "rows": 52000}},
            {"path": "suppliers/purchase-invoices.pdf", "title": "Supplier invoices",
             "description": "Fake supplier invoice bundle.",
             "fake_data": {"store": "{org}", "file": "supplier_invoices_fake.pdf", "amount": 880000}},
            {"path": "payments/refund-queue.xlsx", "title": "Refund queue",
             "description": "Fake payment refund queue.",
             "fake_data": {"store": "{org}", "gateway": "SSLCOMMERZ", "file": "refund_queue_fake.xlsx"}},
            {"path": "hr/employee-salary-2026.xlsx", "title": "Employee salary sheet",
             "description": "Fake salary sheet.",
             "fake_data": {"store": "{org}", "city": "{city}", "file": "salary_fake.xlsx"}},
            {"path": "it/admin-panel-credentials.txt", "title": "Admin panel notes",
             "description": "Fake admin notes with example text only.",
             "fake_data": {"store": "{org}", "file": "admin_notes_fake.txt", "note": "not a real secret"}},
        ],
    },
    "healthcare": {
        "label": "Hospital / clinic",
        "geo": {"country": "Global", "city": "Head Office", "currency": "USD"},
        "organization": "City Care Hospital",
        "decoys": [
            {"path": "patients/opd-records-2026.csv", "title": "Patient OPD records",
             "description": "Fake patient record export.",
             "fake_data": {"hospital": "{org}", "file": "opd_records_fake.csv", "rows": 3100}},
            {"path": "lab/report-results.pdf", "title": "Lab test results",
             "description": "Fake lab report bundle.",
             "fake_data": {"hospital": "{org}", "file": "lab_results_fake.pdf"}},
            {"path": "insurance/claim-batch.xlsx", "title": "Insurance claim batch",
             "description": "Fake claim export.",
             "fake_data": {"hospital": "{org}", "file": "claims_fake.xlsx", "claims": 540}},
            {"path": "hr/doctor-roster.html", "title": "Doctor duty roster",
             "description": "Fake roster with example contacts.",
             "fake_data": {"hospital": "{org}", "location": "{city}", "file": "roster_fake.html"}},
            {"path": "it/patient-portal.bak", "title": "Patient portal backup",
             "description": "Fake portal backup.",
             "fake_data": {"hospital": "{org}", "file": "portal_backup_fake.bak"}},
            {"path": "billing/due-payments-2026.csv", "title": "Due payment list",
             "description": "Fake billing export.",
             "fake_data": {"hospital": "{org}", "currency": "USD", "file": "due_payments_fake.csv"}},
        ],
    },
    "education": {
        "label": "School / university",
        "geo": {"country": "Global", "city": "Head Office", "currency": "USD"},
        "organization": "Green Valley University",
        "decoys": [
            {"path": "students/admission-2026.xlsx", "title": "Student admission list",
             "description": "Fake admission sheet.",
             "fake_data": {"school": "{org}", "file": "admission_fake.xlsx", "students": 1200}},
            {"path": "exams/question-papers.zip", "title": "Exam question papers",
             "description": "Fake exam bundle.",
             "fake_data": {"school": "{org}", "file": "question_papers_fake.zip"}},
            {"path": "payroll/teacher-salary.pdf", "title": "Teacher salary sheet",
             "description": "Fake payroll file.",
             "fake_data": {"school": "{org}", "city": "{city}", "file": "salary_fake.pdf"}},
            {"path": "research/funded-project-data.csv", "title": "Research project data",
             "description": "Fake research dataset.",
             "fake_data": {"school": "{org}", "file": "research_fake.csv"}},
            {"path": "it/student-portal-config.txt", "title": "Student portal configuration",
             "description": "Fake portal configuration.",
             "fake_data": {"school": "{org}", "file": "portal_config_fake.txt"}},
            {"path": "hr/staff-contact-list.html", "title": "Staff contact list",
             "description": "Fake contact list with example data.",
             "fake_data": {"school": "{org}", "file": "staff_contacts_fake.html"}},
        ],
    },
    "government": {
        "label": "Government office",
        "geo": {"country": "Global", "city": "Head Office", "currency": "USD"},
        "organization": "District Administration Office",
        "decoys": [
            {"path": "citizens/national-records.xlsx", "title": "Citizen records export",
             "description": "Fake citizen record file.",
             "fake_data": {"office": "{org}", "file": "citizen_records_fake.xlsx", "rows": 8000}},
            {"path": "tenders/bid-opening-2026.pdf", "title": "Tender bid opening minutes",
             "description": "Fake tender document.",
             "fake_data": {"office": "{org}", "file": "bid_opening_fake.pdf"}},
            {"path": "budget/allocation-2026.xlsx", "title": "Budget allocation sheet",
             "description": "Fake budget file.",
             "fake_data": {"office": "{org}", "currency": "USD", "file": "budget_fake.xlsx"}},
            {"path": "hr/officer-list.html", "title": "Officer contact list",
             "description": "Fake staff list.",
             "fake_data": {"office": "{org}", "city": "{city}", "file": "officer_list_fake.html"}},
            {"path": "it/egov-portal-backup.bak", "title": "e-Government portal backup",
             "description": "Fake portal backup.",
             "fake_data": {"office": "{org}", "file": "egov_backup_fake.bak"}},
            {"path": "procurement/supplier-payments.csv", "title": "Supplier payment list",
             "description": "Fake payment list.",
             "fake_data": {"office": "{org}", "file": "supplier_payments_fake.csv"}},
        ],
    },
    "manufacturing": {
        "label": "Factory / manufacturing",
        "geo": {"country": "Global", "city": "Head Office", "currency": "USD"},
        "organization": "Karnaphuli Works Ltd",
        "decoys": [
            {"path": "production/line-plan-2026.xlsx", "title": "Production line plan",
             "description": "Fake production plan.",
             "fake_data": {"factory": "{org}", "file": "line_plan_fake.xlsx", "lines": 12}},
            {"path": "suppliers/contract-terms.pdf", "title": "Supplier contract terms",
             "description": "Fake supplier contract.",
             "fake_data": {"factory": "{org}", "city": "{city}", "file": "contracts_fake.pdf"}},
            {"path": "ot/plc-backup.zip", "title": "PLC program backup",
             "description": "Fake PLC backup file.",
             "fake_data": {"factory": "{org}", "file": "plc_backup_fake.zip"}},
            {"path": "hr/worker-shift-roster.csv", "title": "Worker shift roster",
             "description": "Fake worker roster.",
             "fake_data": {"factory": "{org}", "file": "shift_roster_fake.csv"}},
            {"path": "finance/payroll-jan.xlsx", "title": "Worker payroll sheet",
             "description": "Fake payroll sheet.",
             "fake_data": {"factory": "{org}", "currency": "USD", "file": "payroll_fake.xlsx"}},
            {"path": "it/erp-admin-notes.txt", "title": "ERP admin notes",
             "description": "Fake ERP notes.",
             "fake_data": {"factory": "{org}", "file": "erp_notes_fake.txt"}},
        ],
    },
    "generic": {
        "label": "Generic business (default)",
        "geo": {"country": "Global", "city": "Head Office", "currency": "USD"},
        "organization": "Example Corp",
        "decoys": [
            {"path": "hr/payroll-2026.xlsx", "title": "Payroll export",
             "description": "Fake payroll file.",
             "fake_data": {"company": "{org}", "file": "payroll_fake.xlsx"}},
            {"path": "finance/invoices.pdf", "title": "Invoice bundle",
             "description": "Fake invoice file.",
             "fake_data": {"company": "{org}", "file": "invoices_fake.pdf"}},
            {"path": "it/vpn-config.ovpn", "title": "VPN profile",
             "description": "Fake VPN profile.",
             "fake_data": {"company": "{org}", "file": "vpn_fake.ovpn"}},
            {"path": "backup/database-dump.sql", "title": "Database backup",
             "description": "Fake database backup.",
             "fake_data": {"company": "{org}", "file": "database_fake.sql"}},
            {"path": "hr/employee-list.html", "title": "Employee list",
             "description": "Fake employee list.",
             "fake_data": {"company": "{org}", "city": "{city}", "file": "employees_fake.html"}},
            {"path": "it/admin-panel.txt", "title": "Admin panel notes",
             "description": "Fake admin notes.",
             "fake_data": {"company": "{org}", "file": "admin_notes_fake.txt"}},
        ],
    },
}

COUNTRY_SCENARIO = {
    "bangladesh": "bangladesh", "bd": "bangladesh", "india": "generic", "in": "generic",
    "pakistan": "generic", "pk": "generic", "united states": "generic", "us": "generic",
    "united kingdom": "generic", "gb": "generic", "uk": "generic", "singapore": "generic",
    "sg": "generic", "malaysia": "generic", "my": "generic", "nepal": "generic",
    "sri lanka": "generic", "united arab emirates": "generic", "ae": "generic",
}

DECOYS: list[dict[str, Any]] = SCENARIOS["generic"]["decoys"]

DEFAULT_CONFIG = {
    "enabled": True,
    "name": "RAVXOR built-in honeypot",
    "scenario": "generic",
    "organization": SCENARIOS["generic"]["organization"],
    "country": SCENARIOS["generic"]["geo"]["country"],
    "city": SCENARIOS["generic"]["geo"]["city"],
    "hostname": "honeypot-01",
    "auto_respond": True,
    "paths": [d["path"] for d in DECOYS],
}


def _resolve(config: dict[str, Any]) -> tuple[str, str, str, str]:
    scenario = str(config.get("scenario") or "generic").lower()
    country = str(config.get("country") or "").strip()[:60]
    if scenario == "auto":
        scenario = COUNTRY_SCENARIO.get(country.lower(), "generic")
    if scenario not in SCENARIOS:
        scenario = "generic"
    meta = SCENARIOS[scenario]
    org = str(config.get("organization") or "").strip()[:100] or meta["organization"]
    city = str(config.get("city") or "").strip()[:60] or meta["geo"]["city"]
    country_out = country or meta["geo"]["country"]
    return scenario, org, city, country_out


def _sub(value: Any, replacements: dict[str, str]) -> Any:
    if isinstance(value, str):
        out = value
        for key, replacement in replacements.items():
            out = out.replace("{" + key + "}", replacement)
        return out
    if isinstance(value, dict):
        return {_sub(k, replacements): _sub(v, replacements) for k, v in value.items()}
    if isinstance(value, list):
        return [_sub(item, replacements) for item in value]
    return value


def scenario_decoys(config: dict[str, Any]) -> list[dict[str, Any]]:
    scenario, org, city, country = _resolve(config)
    replacements = {"org": org, "city": city, "country": country}
    return _sub(SCENARIOS[scenario]["decoys"], replacements)


def scenario_catalog() -> list[dict[str, Any]]:
    return [{"id": key, "label": meta["label"], "geo": meta["geo"],
             "default_organization": meta["organization"], "decoy_count": len(meta["decoys"])}
            for key, meta in SCENARIOS.items()] + [
        {"id": "auto", "label": "Auto from country", "geo": {}, "default_organization": "",
         "decoy_count": 0}]


def ensure_defaults(tenant_id: str) -> None:
    """Create the default honeypot configuration for a tenant if missing."""
    db = get_db()
    row = db.one("SELECT value_json FROM settings WHERE tenant_id=? AND key='honeypot_config'", (tenant_id,))
    if not row:
        db.execute("INSERT OR IGNORE INTO settings (tenant_id, key, value_json, updated_at) VALUES (?,?,?,?)",
                   (tenant_id, "honeypot_config", j(DEFAULT_CONFIG), utcnow()))


def get_config(tenant_id: str) -> dict[str, Any]:
    ensure_defaults(tenant_id)
    row = get_db().one("SELECT value_json FROM settings WHERE tenant_id=? AND key='honeypot_config'", (tenant_id,))
    stored = unj(row["value_json"], {}) if row else {}
    config = {**DEFAULT_CONFIG, **(stored if isinstance(stored, dict) else {})}
    decoys = scenario_decoys(config)
    config["paths"] = [d["path"] for d in decoys]
    config["resolved_scenario"], config["resolved_organization"], config["resolved_city"], config["resolved_country"] = \
        _resolve(config)
    return config


def save_config(tenant_id: str, payload: Any, actor: str) -> dict[str, Any]:
    if not isinstance(payload, dict) or not payload:
        raise ValueError("config patch must be a non-empty object")
    with get_db().tx() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT value_json FROM settings WHERE tenant_id=? AND key='honeypot_config'",
                           (tenant_id,)).fetchone()
        previous = unj(row["value_json"], {}) if row else {}
        current = {**DEFAULT_CONFIG, **(previous if isinstance(previous, dict) else {})}
        stored = _merge_config(current, payload)
        conn.execute("INSERT OR REPLACE INTO settings (tenant_id, key, value_json, updated_at) VALUES (?,?,?,?)",
                     (tenant_id, "honeypot_config", j(stored), utcnow()))
        audit(tenant_id, actor, "honeypot.config.update",
              detail={key: stored[key] for key in payload}, transaction=conn)
    return get_config(tenant_id)


def _merge_config(current: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    old_scenario = str(current.get("scenario") or "generic")
    allowed = ("enabled", "scenario", "organization", "country", "city", "hostname", "auto_respond", "name")
    for key in payload:
        if key not in allowed:
            raise ValueError(f"unknown honeypot setting '{key}'")
    for key in ("enabled", "auto_respond"):
        if key in payload:
            if not isinstance(payload[key], bool):
                raise ValueError(f"{key} must be true or false")
            current[key] = payload[key]
    if "scenario" in payload:
        scenario = str(payload["scenario"] or "").strip().lower()
        if scenario not in SCENARIOS and scenario != "auto":
            raise ValueError("scenario must be one of: " + ", ".join(sorted(SCENARIOS)) + ", auto")
        current["scenario"] = scenario
        if scenario != old_scenario and scenario in SCENARIOS:
            meta = SCENARIOS[scenario]
            if "organization" not in payload:
                current["organization"] = meta["organization"]
            if "city" not in payload:
                current["city"] = meta["geo"]["city"]
            if "country" not in payload:
                current["country"] = meta["geo"]["country"]
    for key, limit in (("organization", 100), ("country", 60), ("city", 60), ("name", 120)):
        if key in payload:
            value = str(payload[key] or "").strip()
            if len(value) > limit or any(ord(ch) < 32 for ch in value):
                raise ValueError(f"{key} must be single-line text under {limit} characters")
            if key == "organization" and value and len(value) < 2:
                raise ValueError("organization must be at least 2 characters")
            current[key] = value
        elif key in ("organization", "city", "country"):
            current[key] = str(current.get(key) or "").strip()
    if "hostname" in payload:
        host = str(payload["hostname"] or "").strip()
        if not host or not __import__("re").fullmatch(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,119}$", host):
            raise ValueError("hostname may contain only letters, digits, dot, dash, and underscore")
        current["hostname"] = host
    if "name" in payload:
        current["name"] = str(payload["name"] or "").strip()[:120]
    if not current.get("country"):
        current["country"] = SCENARIOS[current["scenario"]]["geo"]["country"] if current["scenario"] in SCENARIOS \
            else DEFAULT_CONFIG["country"]
    # Keep a clean stored record.
    stored = {k: current.get(k) for k in ("enabled", "name", "scenario", "organization", "country", "city",
                                          "hostname", "auto_respond")}
    decoys = scenario_decoys(stored)
    stored["paths"] = [d["path"] for d in decoys]
    return stored


def public_status(tenant_id: str, config: dict[str, Any]) -> dict[str, str]:
    from .config import settings

    if "honeypot" not in settings.modules:
        reason = "The honeypot module is off on this server."
    elif not config.get("enabled", True):
        reason = "The public decoy is off in the honeypot settings."
    elif get_db().single_active_tenant() != tenant_id:
        reason = "The public decoy requires a single active tenant. Use scoped canary links on shared servers."
    else:
        return {"base_path": "/honeypot", "note": "Rate-limited HTTP visits feed detection. "
                "Local blocks and cases depend on deployment mode, response policy and safety limits."}
    return {"base_path": "", "note": reason}


def match_decoy(path: str, decoys: list[dict[str, Any]] | None = None) -> dict[str, Any] | None:
    clean = path.strip("/").lower()
    for decoy in (decoys if decoys is not None else DECOYS):
        if clean == decoy["path"].lower() or clean.endswith(decoy["path"].split("/")[-1].lower()):
            return decoy
    return None


_RL_LOCK = threading.Lock()
_RL_WINDOW = 60.0
_RL_LIMIT = 60
_RL_HITS: dict[str, list[float]] = {}


def allow_hit(source_ip: str, limit: int = _RL_LIMIT, window: float = _RL_WINDOW) -> bool:
    """Simple per-source rate limit so the public decoy cannot flood events or alerts."""
    key = str(source_ip or "unknown")[:80]
    now = time.monotonic()
    with _RL_LOCK:
        if len(_RL_HITS) > 5000:
            cutoff = now - window
            for old_key in [k for k, v in _RL_HITS.items() if not v or v[-1] < cutoff]:
                _RL_HITS.pop(old_key, None)
            if len(_RL_HITS) > 5000:
                _RL_HITS.clear()
        hits = [t for t in _RL_HITS.get(key, []) if now - t < window]
        if len(hits) >= limit:
            _RL_HITS[key] = hits
            return False
        hits.append(now)
        _RL_HITS[key] = hits
    return True


def record_hit(tenant_id: str, path: str, method: str, source_ip: str, user_agent: str,
               submitted: dict[str, Any] | None = None, *, simulated: bool = False) -> dict[str, Any]:
    """Feed a honeypot interaction into ingest, detection, and the auto responder."""
    from .pipeline import ingest_event

    config = get_config(tenant_id)
    decoys = scenario_decoys(config)
    decoy = match_decoy(path, decoys)
    title = decoy["title"] if decoy else "Honeypot path touched"
    data: dict[str, Any] = {
        "hostname": config.get("hostname", "honeypot-01"),
        "path": ("/" + path.strip("/"))[:300],
        "method": method.upper()[:10],
        "user_agent": (user_agent or "")[:300],
        "decoy_title": title,
        "scenario": config.get("resolved_scenario") or "generic",
        "organization": config.get("resolved_organization") or "",
        "country": config.get("resolved_country") or "",
        "city": config.get("resolved_city") or "",
        "simulated": bool(simulated),
        "submitted_fields": sorted(str(k)[:60] for k in (submitted or {}).keys())[:20],
    }
    if decoy:
        data["decoy_path"] = decoy["path"]
        data["fake_file"] = decoy["fake_data"].get("file", decoy["path"].split("/")[-1])
    event = {"event_type": "honeypot_hit", "source": "honeypot", "ts": utcnow(),
             "data": data | {"src_ip": source_ip or "unknown"}}
    result = ingest_event(tenant_id, "honeypot", event, actor="honeypot")
    alert_ids = result.get("alerts") or []
    defense_result: dict[str, Any] | None = None
    if config.get("auto_respond", True) and not simulated:
        try:
            from . import defense
            defense_result = defense.auto_respond_honeypot(
                tenant_id, {"source_ip": source_ip, "path": path, "method": method,
                            "user_agent": user_agent, "simulated": simulated, "alert_ids": alert_ids},
                actor="honeypot")
        except Exception as exc:  # never break the request path on a responder error
            defense_result = {"enabled": True, "immediate": False, "action": "error",
                              "detail": str(exc)[:160]}
    out: dict[str, Any] = {"matched": bool(decoy), "decoy": decoy["title"] if decoy else None,
                           "alert_id": alert_ids[0] if alert_ids else None, "alert_ids": alert_ids,
                           "matched_rules": result.get("matches") or 0}
    if defense_result is not None:
        out["auto_response"] = defense_result
    return out


def list_hits(tenant_id: str, limit: int = 100) -> list[dict[str, Any]]:
    rows = get_db().query(
        "SELECT id, ts, source, raw_json, normalized_json FROM events WHERE tenant_id=?"
        " AND (source='honeypot' OR event_type='honeypot_hit') ORDER BY id DESC LIMIT ?",
        (tenant_id, max(1, min(limit, 500))))
    out = []
    for row in rows:
        raw = unj(row["raw_json"], {})
        normalized = unj(row["normalized_json"], {})
        out.append({"id": row["id"], "ts": row["ts"], "source": row["source"],
                    "path": raw.get("path") or normalized.get("url", {}).get("path") or "",
                    "decoy": raw.get("decoy_title") or "", "src_ip": raw.get("src_ip") or "",
                    "method": raw.get("method") or "", "simulated": bool(raw.get("simulated")),
                    "scenario": raw.get("scenario") or "", "organization": raw.get("organization") or ""})
    return out


def decoy_page(decoy: dict[str, Any] | None) -> str:
    """Return a fake HTML page. It is safe to serve to attackers; no secrets."""
    title = html.escape(decoy["title"] if decoy else "Document not found")
    rows = ""
    if decoy:
        for key, value in decoy["fake_data"].items():
            rows += f"<tr><th>{html.escape(str(key))}</th><td>{html.escape(str(value)[:600])}</td></tr>"
    return (
        "<!doctype html><html><head><meta charset='utf-8'><title>" + title + "</title>"
        "<style>body{font-family:system-ui;background:#111;color:#ddd;padding:30px}"
        "table{border-collapse:collapse}th,td{border:1px solid #444;padding:8px;text-align:left}"
        ".warn{color:#ed1b2e;font-weight:700}</style></head><body>"
        "<p class='warn'>DECOY RECORD — this is a honeypot. Your access has been logged.</p>"
        f"<h1>{title}</h1><table>{rows}</table></body></html>"
    )
