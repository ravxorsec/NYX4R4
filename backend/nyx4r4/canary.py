"""Passive access observations. No remote lookups or active callbacks."""
import ipaddress
import json
import os
import re
from pathlib import Path

from . import defense
from .db import get_db
from .pipeline import ingest_event
from .security import RateLimiter, utcnow

limits = RateLimiter(120, 60)


def _context(peer):
    # Operator-supplied exact matches only. A relay address says nothing about its user.
    try:
        address = str(ipaddress.ip_address(peer))
        path = Path(os.environ["NYX4R4_IP_CONTEXT"])
        if path.stat().st_size > 2_000_000:
            return {}
        entry = json.loads(path.read_text(encoding="utf8")).get(address, {})
        return {"approx_region": str(entry.get("region", ""))[:80],
                "listed_tor_exit": entry.get("tor_exit") is True}
    except (KeyError, ValueError, OSError, AttributeError, RecursionError):
        return {}


def observe(token, request, *, credential=False):
    peer = request.client.host if request.client else "unknown"
    if not limits.check(peer) or not re.fullmatch(r"[A-Za-z0-9_-]{16,80}", token):
        return
    item = get_db().one("SELECT * FROM canaries WHERE token=? AND tenant_id IN (SELECT id FROM tenants WHERE status='active')", (token,))
    if not item or item["kind"] == "dns" or (credential and item["kind"] != "fake_credential"):
        return
    fields = {"method": request.method}
    for name in ("user-agent", "accept", "accept-language"):
        value = request.headers.get(name, "").replace(token, "[redacted]")
        fields[name.replace("-", "_")] = "".join(c for c in value[:240] if c.isprintable())
    record(item, peer, fields)


def record(item, peer, fields, actor="deception-sensor"):
    tenant, stamp = item["tenant_id"], utcnow()
    data = {"hostname": "deception-sensor", "src_ip": peer, "path": item["label"],
            "kind": item["kind"], "canary_id": item["id"], **fields, **_context(peer)}
    placement=get_db().one("SELECT host,location FROM canary_placement WHERE id=?",(item["id"],))
    if placement:
        data.update(placement_host=placement["host"],location=placement["location"])
    result = ingest_event(tenant, "deception", {"event_type": "honeytoken_access", "ts": stamp,
                          "severity": 9, "data": data}, actor=actor)
    get_db().execute("UPDATE canaries SET hits=hits+1,last_hit=? WHERE id=? AND tenant_id=?",
                     (stamp, item["id"], tenant))
    try:
        public = ipaddress.ip_address(peer).is_global
    except ValueError:
        public = False
    # Link scanners, resolvers and shared relays must never trigger automatic denial.
    block = (public and item["kind"] == "fake_credential" and fields["method"] == "POST"
             and not data.get("listed_tor_exit") and os.getenv("NYX4R4_CANARY_BLOCK") == "1")
    defense.auto_respond_honeypot(tenant, {"source_ip": peer, "path": item["label"],
        "alert_ids": result.get("alerts", []), "allow_block": block}, actor=actor)
    return {"alerts": result.get("alerts", []), "observed_at": stamp}
