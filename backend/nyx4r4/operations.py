"""Tenant intake budgets and passive industrial safety policy."""
from .db import get_db, unj
from .security import utcnow

OT_TAGS = frozenset({"ot", "ics", "scada", "industrial", "monitor-only"})


def passive(tags):
    return isinstance(tags, list) and any(str(t).strip().casefold() in OT_TAGS for t in tags)


def protected_target(tenant, value):
    rows = get_db().query("SELECT tags_json, asset_type FROM assets WHERE tenant_id=? AND (hostname=? OR ip=?)",
                          (tenant, value, value))
    return any(row["asset_type"] == "plc" or passive(unj(row["tags_json"], [])) for row in rows)


def reserve(tenant, count):
    """Charge validated API batches before their first write, shared across keys."""
    minute = utcnow()[:16]
    with get_db().tx() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT settings_json FROM tenants WHERE id=? AND status='active'", (tenant,)).fetchone()
        if not row:
            return False
        maximum = unj(row["settings_json"], {}).get("api_events_per_minute", 30000)
        if count > maximum:
            return False
        return bool(conn.execute(
            "INSERT INTO api_usage(tenant_id, minute, used) VALUES(?,?,?) ON CONFLICT(tenant_id) DO UPDATE SET "
            "minute=excluded.minute, used=CASE WHEN minute=excluded.minute THEN used+excluded.used ELSE excluded.used END "
            "WHERE minute<>excluded.minute OR used+excluded.used<=?", (tenant, minute, count, maximum)).rowcount)


def mark_passive(conn, tenant, asset_id, event, now):
    """Treat both observed endpoints as passive. Never connect to them."""
    import ipaddress
    import uuid
    from .db import j

    ids = {asset_id} if asset_id else set()
    for side in ("source", "destination"):
        try:
            ip = str(ipaddress.ip_address(str(event.get(side, {}).get("ip"))))
        except ValueError:
            continue
        rows = conn.execute("SELECT id FROM assets WHERE tenant_id=? AND (ip=? OR hostname=?)",
                            (tenant, ip, ip)).fetchall()
        if not rows:
            key = str(uuid.uuid4())
            conn.execute("INSERT INTO assets(id,tenant_id,hostname,ip,criticality,created_at,updated_at) "
                         "VALUES(?,?,?,?,?,?,?)", (key, tenant, ip, ip, "high", now, now))
            ids.add(key)
        ids.update(row["id"] for row in rows)
    for key in ids:
        row = conn.execute("SELECT tags_json, asset_type FROM assets WHERE tenant_id=? AND id=?", (tenant, key)).fetchone()
        tags = unj(row["tags_json"], [])
        if not passive(tags):
            conn.execute("UPDATE assets SET tags_json=?, updated_at=? WHERE tenant_id=? AND id=?",
                         (j([*tags, "ot"]), now, tenant, key))
