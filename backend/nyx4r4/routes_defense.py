"""Zero-trust, layered defense, OSINT, integrations, CA, and update endpoints."""
from __future__ import annotations


from fastapi import APIRouter, Body, Header, HTTPException, Request
from fastapi.responses import PlainTextResponse

from . import defense, honeypot, updater
from .auth import capabilities_for, require
from .security import audit

router = APIRouter(prefix="/api/defense", tags=["defense"])
public_router = APIRouter(tags=["public"])


def _bad(exc: ValueError) -> HTTPException:
    return HTTPException(status_code=422, detail=str(exc))


@router.get("/overview")
def overview(request: Request) -> dict:
    user = require("read")(request)
    return defense.defense_overview(user["tenant_id"])


@router.get("/config")
def get_config(request: Request) -> dict:
    user = require("read")(request)
    return {"config": defense.get_config(user["tenant_id"])}


@router.patch("/config")
def patch_config(payload: dict, request: Request) -> dict:
    user = require("admin")(request)
    try:
        config = defense.save_config(user["tenant_id"], payload, user["email"])
    except ValueError as exc:
        raise _bad(exc)
    return {"ok": True, "config": config}


@router.get("/actions")
def actions(request: Request, limit: int = 100) -> dict:
    user = require("read")(request)
    return {"actions": defense.list_actions(user["tenant_id"], limit)}


@router.post("/zero-trust/evaluate")
def zero_trust(payload: dict, request: Request) -> dict:
    user = require("investigate")(request)
    try:
        return defense.evaluate_zero_trust(user["tenant_id"], payload, user["email"])
    except ValueError as exc:
        raise _bad(exc)


@router.get("/osi")
def osi(request: Request) -> dict:
    user = require("read")(request)
    return defense.osi_coverage(user["tenant_id"])


@router.post("/ids/inspect")
def ids_inspect(payload: dict, request: Request) -> dict:
    user = require("investigate")(request)
    try:
        return defense.inspect_ids(user["tenant_id"], payload, user["email"])
    except ValueError as exc:
        raise _bad(exc)


@router.post("/email/analyze")
def email_analyze(payload: dict, request: Request) -> dict:
    user = require("investigate")(request)
    try:
        return defense.analyze_email(user["tenant_id"], payload, user["email"])
    except ValueError as exc:
        raise _bad(exc)


# ------------------------------------------------------------------ asset inventory and monitoring
@router.get("/assets")
def assets(request: Request) -> dict:
    user = require("read")(request)
    return defense.asset_monitoring(user["tenant_id"])


@router.post("/assets")
def add_asset(payload: dict, request: Request) -> dict:
    user = require("investigate")(request)
    try:
        return defense.add_asset(user["tenant_id"], payload, user["email"])
    except ValueError as exc:
        raise _bad(exc)


# ------------------------------------------------------------------ integrations
@router.get("/integrations")
def integrations(request: Request) -> dict:
    user = require("read")(request)
    return defense.get_integrations(user["tenant_id"])


@router.put("/integrations/{provider}")
def update_integration(provider: str, payload: dict, request: Request) -> dict:
    user = require("admin")(request)
    try:
        return defense.save_integration(user["tenant_id"], provider, payload, user["email"])
    except ValueError as exc:
        raise _bad(exc)


@public_router.post("/api/integrations/{provider}/events")
def integration_webhook(provider: str, payload: dict, request: Request,
                        x_api_key: str | None = Header(default=None)) -> dict:
    """Receive payment or ERP events with an ingest API key."""
    from .routes_ops import _tenant_from_key
    tenant_id, label = _tenant_from_key(x_api_key)
    data = payload if isinstance(payload, dict) else {}
    if isinstance(payload.get("event"), dict):
        data = {**data, **payload["event"]}
    try:
        return defense.ingest_integration_event(tenant_id, provider, data, f"webhook:{label}")
    except ValueError as exc:
        raise _bad(exc)


# ------------------------------------------------------------------ OSINT, social, dark web
@router.get("/osint/social")
def social_list(request: Request, employee: str | None = None) -> dict:
    user = require("read")(request)
    return defense.list_social_accounts(user["tenant_id"], employee)


@router.post("/osint/social")
def social_add(payload: dict, request: Request) -> dict:
    user = require("investigate")(request)
    try:
        return defense.add_social_account(user["tenant_id"], payload, user["email"])
    except ValueError as exc:
        raise _bad(exc)


@router.post("/osint/social/check")
def social_check(request: Request, payload: dict | None = Body(default=None)) -> dict:
    user = require("investigate")(request)
    try:
        return defense.check_social_accounts(user["tenant_id"], payload or {}, user["email"])
    except ValueError as exc:
        raise _bad(exc)


@router.post("/osint/employee-check")
def employee_check(payload: dict, request: Request) -> dict:
    user = require("investigate")(request)
    try:
        return defense.employee_exposure_check(user["tenant_id"], payload, user["email"])
    except ValueError as exc:
        raise _bad(exc)


@router.post("/osint/darkweb/check")
def darkweb_check(payload: dict, request: Request) -> dict:
    user = require("investigate")(request)
    try:
        return defense.darkweb_check(user["tenant_id"], payload, user["email"])
    except ValueError as exc:
        raise _bad(exc)


@router.post("/osint/breach/import")
def breach_import(payload: dict, request: Request) -> dict:
    user = require("admin")(request)
    try:
        return defense.import_breach_records(user["tenant_id"], payload, user["email"])
    except ValueError as exc:
        raise _bad(exc)


@router.get("/osint/reports")
def osint_reports(request: Request, limit: int = 50) -> dict:
    user = require("read")(request)
    return defense.exposure_reports(user["tenant_id"], limit)


# ------------------------------------------------------------------ CA certificate
@router.get("/ca")
def ca_info(request: Request) -> dict:
    require("read")(request)
    info = defense.ca_certificate()
    if info.get("pem"):
        # The PEM is also available from the public download route.
        info = {k: v for k, v in info.items() if k != "pem"}
    return info


@public_router.get("/nyx4r4-ca.crt")
def ca_download() -> PlainTextResponse:
    info = defense.ca_certificate()
    if not info.get("available"):
        raise HTTPException(status_code=404, detail="no server certificate is configured")
    return PlainTextResponse(
        info["pem"], media_type="application/x-x509-ca-cert",
        headers={"Content-Disposition": 'attachment; filename="nyx4r4-ca.crt"',
                 "Cache-Control": "no-store"})


# ------------------------------------------------------------------ update check
@router.get("/update/status")
def update_status(request: Request) -> dict:
    require("read")(request)
    return {**updater.load_status(), "instructions": updater.update_instructions()}


@router.post("/update/check")
def update_check(request: Request) -> dict:
    user = require("admin")(request)
    result = updater.check_for_update(store=True)
    audit(user["tenant_id"], user["email"], "system.update_check",
          detail={"latest": result.get("latest_version"), "available": result.get("update_available"),
                  "error": result.get("error")})
    return result


# ------------------------------------------------------------------ honeypot config and actions
@router.get("/honeypot")
def honeypot_defense(request: Request) -> dict:
    user = require("read")(request)
    tenant_id = user["tenant_id"]
    config = honeypot.get_config(tenant_id)
    actions = [a for a in defense.list_actions(tenant_id, limit=200) if a.get("kind") == "honeypot"]
    return {"config": config, "scenarios": honeypot.scenario_catalog(),
            "decoys": honeypot.scenario_decoys(config), "auto_actions": actions[:50],
            "can_configure": "admin" in capabilities_for(user["role"]), **honeypot.public_status(tenant_id, config)}


@router.patch("/honeypot/config")
def honeypot_config(payload: dict, request: Request) -> dict:
    user = require("admin")(request)
    try:
        config = honeypot.save_config(user["tenant_id"], payload, user["email"])
    except ValueError as exc:
        raise _bad(exc)
    return {"ok": True, "config": config, "decoys": honeypot.scenario_decoys(config)}
