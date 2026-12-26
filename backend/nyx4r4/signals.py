"""Tenant-local enrichment. No network clients, remote commands or model loading."""

from __future__ import annotations
import re
from datetime import datetime, timezone, timedelta
from hashlib import sha256

from fastapi import APIRouter, HTTPException, Request
from . import baseline, inventory
from .auth import require
from .db import get_db, j, unj
from .detection import _extract_entity, get_field
from .security import audit, utcnow

router = APIRouter(prefix="/signals")
FIELDS = {
    "ip": ["source.ip", "destination.ip"],
    "domain": ["dns.question.name"],
    "sha256": ["file.hash.sha256", "process.hash.sha256"],
    "url": ["url.full"],
    "filename": ["file.name"],
    "ja3": ["tls.ja3"],
    "ja4": ["tls.ja4"],
    "canary": ["raw.canary_id"],
    "md5": ["raw.md5"],
    "email": ["raw.email.sender"],
}


def setting(tenant, key, default):
    row = get_db().one(
        "SELECT value_json FROM settings WHERE tenant_id=? AND key=?", (tenant, "signals:" + key)
    )
    return unj(row["value_json"], default) if row else default


def save(tenant, key, data, actor):
    with get_db().tx() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO settings(tenant_id,key,value_json,updated_at) VALUES(?,?,?,?)",
            (tenant, "signals:" + key, j(data), utcnow()),
        )
        audit(
            tenant,
            actor,
            "signals.configure",
            key,
            detail={"digest": sha256(j(data).encode()).hexdigest()},
            transaction=conn,
        )


def match(event, key, title, why, entity, level="medium"):
    return dict(
        rule_key="signal-" + key,
        name=title,
        description=why,
        level=level,
        confidence=0.74,
        entity=entity,
        attack=[],
        dedup_key=sha256(j([key, entity]).encode()).hexdigest(),
    )


def drain(tenant, indicator=None):
    db = get_db()
    count = 0
    for row in db.query(
        """SELECT q.id,q.before_id,i.value,i.ioc_type,i.expires_at FROM indicator_replay q
              JOIN indicators i ON i.id=q.id AND i.tenant_id=q.tenant_id
              WHERE q.tenant_id=? AND (? IS NULL OR q.id=?) ORDER BY q.rowid LIMIT 8""",
        (tenant, indicator, indicator),
    ):
        if not row["expires_at"] or row["expires_at"] > utcnow():
            count += retro(tenant, row["ioc_type"], row["value"], row["before_id"])
        db.execute("DELETE FROM indicator_replay WHERE tenant_id=? AND id=?", (tenant, row["id"]))
    return count


def retro(tenant, kind, value, before=None):
    from .pipeline import fuse_alert

    if kind not in FIELDS:
        return 0
    db = get_db()
    found = []
    total = 0
    for row in db.query(
        "SELECT * FROM (SELECT id,normalized_json FROM events WHERE tenant_id=? AND id<? ORDER BY id DESC LIMIT 500) WHERE length(normalized_json)<65536 ORDER BY id DESC",
        (tenant, before or 2**63 - 1),
    ):
        total += len(row["normalized_json"])
        if total > 4000000:
            break
        e = unj(row["normalized_json"], {})
        for field in FIELDS[kind]:
            v = get_field(e, field)
            if not isinstance(v, str):
                continue
            if (
                v.lower().rstrip(".") == value.lower().rstrip(".")
                if kind in ("domain", "ja3", "ja4", "sha256", "md5")
                else v == value
            ):
                found.append((row["id"], e))
                break
    if found:
        rid, event = found[0]
        m = match(
            event,
            "retro-" + kind,
            "Earlier " + kind + " observations",
            f"{len(found)} prior matching events in bounded replay.",
            {"indicator": value},
        )
        result = fuse_alert(tenant, m, event, rid)
        if result.get("alert_id"):
            db.executemany(
                "INSERT OR IGNORE INTO alert_events(alert_id,event_id) VALUES (?,?)",
                [(result["alert_id"], str(i)) for i, _ in found],
            )
    return len(found)


def document_domain(name):
    if not isinstance(name, str) or not 1 <= len(name) <= 254:
        raise ValueError("Invalid DNS name")
    name = name.removesuffix(".").lower()
    if not all(re.fullmatch("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x) for x in name.split(".")):
        raise ValueError("Use an ASCII hostname")
    return name


def dns(tenant, host, name):
    name = document_domain(name)
    policy = setting(tenant, "dns", {})
    if not policy.get("enabled"):
        return {"action": "pass", "reason": "disabled"}
    for key in (host, "*"):
        item = policy["overrides"].get(key, {}).get(name)
        if item:
            return {"action": item, "reason": "host" if key != "*" else "organization"}
    row = get_db().one(
        "SELECT tags_json FROM indicators WHERE tenant_id=? AND ioc_type='domain' AND lower(rtrim(value,'.'))=? AND (expires_at IS NULL OR expires_at>?)",
        (tenant, name, utcnow()),
    )
    blocked = row and "blocked" in unj(row["tags_json"], [])
    return {"action": "sinkhole" if blocked else "pass", "reason": "indicator" if blocked else "default"}


def enrich(tenant, event, conn, severity):
    asset = conn.execute(
        "SELECT site,asset_type FROM assets WHERE tenant_id=? AND id=?",
        (tenant, event.get("asset", {}).get("id")),
    ).fetchone()
    if asset:
        group = baseline.scope(asset["site"], asset["asset_type"])
        model = conn.execute(
            "SELECT value_json FROM settings WHERE tenant_id=? AND key=?", (tenant, "signals:model:" + group)
        ).fetchone()
        if model:
            event["ensemble"] = {
                **baseline.score(unj(model[0], {}), baseline.features(event["raw"], severity)),
                "scope": group,
            }
    entity = _extract_entity(event)
    for kind, fp in event.get("tls", {}).items():
        reputation = conn.execute(
            "SELECT confidence FROM indicators WHERE tenant_id=? AND ioc_type=? AND value=? AND (expires_at IS NULL OR expires_at>?)",
            (tenant, kind, fp, utcnow()),
        ).fetchone()
        event.setdefault("tls_reputation", {})[kind] = {
            "listed": bool(reputation),
            "confidence": reputation[0] if reputation else None,
        }
        conn.execute(
            "INSERT INTO fingerprint_history(tenant_id,kind,value,host,ip,first_seen,last_seen,hits) VALUES(?,?,?,?,?,?,?,1) ON CONFLICT(tenant_id,kind,value,host,ip) DO UPDATE SET last_seen=excluded.last_seen,hits=hits+1",
            (tenant, kind, fp, entity.get("host", "")[:240], entity.get("ip", "")[:64], utcnow(), utcnow()),
        )


def assess(tenant, event, rid):
    db = get_db()
    entity = _extract_entity(event)
    findings = []

    def add(key, title, reason, extra=None, level="medium"):
        findings.append(match(event, key, title, reason, {**entity, **(extra or {})}, level))

    for kind, fp in event.get("tls", {}).items():
        info = db.required(
            "SELECT sum(hits) n,count(distinct nullif(ip,'')) ips FROM fingerprint_history WHERE tenant_id=? AND kind=? AND value=?",
            (tenant, kind, fp),
        )
        known = db.one(
            "SELECT confidence FROM indicators WHERE tenant_id=? AND ioc_type=? AND value=? AND (expires_at IS NULL OR expires_at>?)",
            (tenant, kind, fp, utcnow()),
        )
        if known or info["ips"] >= 2:
            add(
                "tls-" + kind,
                kind.upper() + " intelligence match" if known else kind.upper() + " shared across IPs",
                f"{info['n']} observations across {info['ips']} source IPs. Shared clients are common.",
                {kind: fp},
                "high" if known else "low",
            )
            if (
                info["ips"] == 2
                and db.required(
                    "SELECT sum(hits) n FROM fingerprint_history WHERE tenant_id=? AND kind=? AND value=? AND ip=?",
                    (tenant, kind, fp, entity.get("ip", "")),
                )["n"]
                == 1
            ):
                retro(tenant, kind, fp, rid)
    if event["event"]["type"] == "honeytoken_access" and event["raw"].get("canary_id"):
        ident = event["raw"]["canary_id"]
        if isinstance(ident, str) and db.one(
            "SELECT id FROM canaries WHERE tenant_id=? AND id=? AND hits=0", (tenant, ident)
        ):
            retro(tenant, "canary", ident, rid)
    if (
        event["event"]["type"] == "model_drift"
        and event["event"]["source"] == "baseline-monitor"
        and drift(tenant)["warning"]
    ):
        add(
            "drift",
            "Review baseline drift",
            "Recent reviewed false-positive share rose by at least 20 percentage points.",
        )
    if "domain" in entity and isinstance(get_field(event, "dns.question.name"), str):
        try:
            policy = dns(tenant, entity.get("host", ""), entity["domain"])
            if policy["action"] == "sinkhole":
                add("dns", "DNS sinkhole policy match", policy["reason"])
        except ValueError:
            pass
    score = event.get("ensemble", {})
    if score.get("votes", 0) >= 2:
        add("novel", "Review unusual event", j(score), {"scope": score["scope"]})
    raw = event["raw"]
    if (event["event"]["type"] == "scanner_finding"
            and raw.get("rating") in ("critical", "high", "error")):
        add("scanner", "Review elevated scanner finding",
            "The imported scanner rated this finding " + raw["rating"] + ". Verify the original report.",
            {"tool": str(raw.get("tool"))[:64], "finding": str(raw.get("finding_id"))[:180]}, "high")
    if event["event"]["type"] == "host_inventory":
        if raw.get("visibility_gaps"):
            add(
                "visibility",
                "Endpoint visibility discrepancy",
                "Check permissions, namespaces and transient processes before escalating.",
            )
        if raw.get("persistence_changes"):
            add(
                "persistence",
                "Startup metadata changed",
                "Check the changed startup entries against the maintenance window.",
            )
        if raw.get("packages"):
            try:
                report = inventory.export(
                    raw["packages"], setting(tenant, "feed", []), setting(tenant, "internal", [])
                )
                if report["findings"]:
                    add("supply", "Software inventory needs review", j(report["findings"][:3])[:800])
            except ValueError:
                pass
    return findings


def drift(tenant):
    rows = get_db().query(
        "SELECT status FROM alerts WHERE tenant_id=? AND rule_key='signal-novel' AND status IN ('false_positive','resolved') ORDER BY updated_at DESC,rowid DESC LIMIT 40",
        (tenant,),
    )
    n = len(rows) // 2
    if n < 5:
        return {"reviewed": len(rows), "warning": False}

    def rate(items):
        return sum(r["status"] == "false_positive" for r in items) / n

    current, prior = rate(rows[:n]), rate(rows[n : 2 * n])
    return {"reviewed": 2 * n, "current": current, "prior": prior, "warning": current >= prior + 0.2}


@router.get("")
def overview(request: Request):
    tenant = require("read")(request)["tenant_id"]
    db = get_db()
    feed = setting(tenant, "feed", [])
    today = datetime.now(timezone.utc).date()

    def window(start, end):
        return len(
            {
                r["cve"]
                for r in feed
                if r.get("cve")
                and str(today - timedelta(days=end))
                < r.get("published", "")
                <= str(today - timedelta(days=start))
            }
        )

    return {
        "velocity": [window(0, 7), window(7, 14)],
        "kev": len({r.get("cve") for r in feed if r.get("kev") and r.get("cve")}),
        "advisories": sorted(feed, key=lambda r: r.get("epss", -1), reverse=True)[:10],
        "drift": drift(tenant),
        "intel": db.query(
            "SELECT ioc_type,count(*) n FROM indicators WHERE tenant_id=? AND (expires_at IS NULL OR expires_at>?) GROUP BY ioc_type",
            (tenant, utcnow()),
        ),
        "fingerprints": db.query(
            "SELECT kind,value,min(first_seen) first_seen,max(last_seen) last_seen,sum(hits) hits,count(distinct nullif(ip,'')) ips,count(distinct nullif(host,'')) hosts FROM fingerprint_history WHERE tenant_id=? GROUP BY kind,value ORDER BY last_seen DESC LIMIT 40",
            (tenant,),
        ),
        "signals": db.query(
            "SELECT a.id,a.title,a.explanation,a.entity_json,a.risk_score,i.case_no FROM alerts a LEFT JOIN incident_alerts ia ON ia.alert_id=a.id LEFT JOIN incidents i ON i.id=ia.incident_id AND i.tenant_id=a.tenant_id WHERE a.tenant_id=? AND a.rule_key LIKE 'signal-%' ORDER BY a.last_seen DESC LIMIT 25",
            (tenant,),
        ),
    }


@router.post("/{operation}")
def configure(operation: str, payload: dict, request: Request):
    user = require("investigate" if operation in ("resolve", "inventory", "history") else "admin")(request)
    tenant, actor = user["tenant_id"], user["email"]
    try:
        if operation == "history":
            fp = str(payload.get("value", ""))
            known = get_db().one(
                "SELECT source,confidence,expires_at FROM indicators WHERE tenant_id=? AND ioc_type IN ('ja3','ja4') AND value=? AND (expires_at IS NULL OR expires_at>?)",
                (tenant, fp, utcnow()),
            )
            return {
                "reputation": known,
                "observations": get_db().query(
                    "SELECT * FROM fingerprint_history WHERE tenant_id=? AND value=? ORDER BY last_seen DESC LIMIT 100",
                    (tenant, str(payload.get("value", ""))),
                ),
            }
        if operation == "rpz":
            policy = setting(tenant, "dns", {})
            if not policy.get("enabled"):
                raise ValueError("DNS policy disabled")
            host = str(payload.get("host", ""))
            rules = {}
            rows = get_db().query(
                "SELECT value,tags_json FROM indicators WHERE tenant_id=? AND ioc_type='domain' AND (expires_at IS NULL OR expires_at>?) LIMIT 10001",
                (tenant, utcnow()),
            )
            if len(rows) > 10000:
                raise ValueError("Review policy size before export")
            for row in rows:
                if "blocked" in unj(row["tags_json"], []):
                    rules[document_domain(row["value"])] = "sinkhole"
            for key in ("*", host):
                rules.update(policy["overrides"].get(key, {}))
            lines = [domain + " CNAME ." for domain, action in sorted(rules.items()) if action == "sinkhole"]
            audit(tenant, actor, "dns.export", host[:120], detail={"entries": len(lines)})
            return {"records": lines}
        if operation == "resolve":
            result = dns(tenant, str(payload.get("host", "")), payload.get("domain"))
            audit(tenant, actor, "dns.evaluate", result["action"])
            return result
        if operation == "inventory":
            packages = payload.get("packages")
            if payload.get("host"):
                entry = get_db().one(
                    "SELECT e.raw_json FROM events e JOIN assets a ON e.asset_id=a.id AND e.tenant_id=a.tenant_id WHERE e.event_type='host_inventory' AND e.tenant_id=? AND a.hostname=? AND json_type(e.raw_json,'$.packages')='array' ORDER BY e.id DESC LIMIT 1",
                    (tenant, str(payload["host"])),
                )
                if not entry:
                    raise ValueError("No software inventory for this host")
                packages = unj(entry["raw_json"], {})["packages"]
            if packages is None:
                packages = inventory.project()
            return inventory.export(packages, setting(tenant, "feed", []), setting(tenant, "internal", []))
        if operation in ("train", "export"):
            site, device = (
                str(payload.get("site") or "Unassigned"),
                str(payload.get("device") or "workstation"),
            )
            key = "model:" + baseline.scope(site, device)
            if operation == "train":
                model = baseline.train(tenant, site, device)
                save(tenant, key, model, actor)
            else:
                model = setting(tenant, key, None)
                if not model:
                    raise ValueError("No model for this cohort")
                audit(tenant, actor, "model.export", key)
            return model
        if operation == "feed":
            rows = inventory.advisories(payload["items"])
            internal = payload.get("internal", [])
            if (
                not isinstance(internal, list)
                or len(internal) > 50
                or not all(isinstance(n, str) and re.fullmatch("[A-Za-z0-9_.-]{1,80}", n) for n in internal)
            ):
                raise ValueError("Invalid internal names")
            save(tenant, "feed", rows, actor)
            save(tenant, "internal", internal, actor)
        elif operation == "dns":
            overrides = payload.get("overrides", {})
            if (
                type(payload.get("enabled")) is not bool
                or not isinstance(overrides, dict)
                or len(overrides) > 100
            ):
                raise ValueError("Invalid DNS policy")
            clean = {}
            for host, items in overrides.items():
                if (
                    not host
                    or len(host) > 240
                    or not isinstance(items, dict)
                    or len(items) > 200
                    or any(action not in ("pass", "sinkhole") for action in items.values())
                ):
                    raise ValueError("Invalid DNS override")
                clean[host] = {document_domain(k): v for k, v in items.items()}
            save(tenant, "dns", {"enabled": payload["enabled"], "overrides": clean}, actor)
        else:
            raise HTTPException(404, "Unknown operation")
        return {"ok": True}
    except (ValueError, TypeError, KeyError, OverflowError) as exc:
        raise HTTPException(422, str(exc)[:160])


def corroborate(tenant, event, row_id):
    """Join independently alerted observations on the same tenant asset."""
    asset = get_field(event, "asset.id")
    if not isinstance(asset, str) or not asset:
        return None
    rows = get_db().query(
        """WITH recent AS (
            SELECT id,source,event_type FROM events
            WHERE tenant_id=? AND asset_id=? AND id<=?
              AND ingest_at>=strftime('%Y-%m-%dT%H:%M:%SZ','now','-15 minutes')
            ORDER BY ingest_at DESC,id DESC LIMIT 100
        )
        SELECT r.id,r.source,r.event_type,a.rule_key FROM recent r
          JOIN alert_events ae ON ae.event_id=CAST(r.id AS TEXT)
          JOIN alerts a ON a.id=ae.alert_id AND a.tenant_id=?
        WHERE a.rule_key LIKE 'nyx-%' AND a.severity IN ('medium','high','critical')
          AND a.status IN ('new','triaged','investigating')
        ORDER BY r.id DESC LIMIT 100""", (tenant, asset, row_id, tenant))
    if not rows or rows[0]["id"] != row_id:
        return None
    if any(len({r[k] for r in rows}) < 3 for k in ("source", "event_type", "rule_key")):
        return None
    evidence = {}
    for r in rows:
        evidence.setdefault(r["source"], f"{r['rule_key']} on event {r['id']}")
    return match(event, "cross-source", "Multiple sources alerted on one asset",
                 "Within 15 minutes of arrival: " + ", ".join(list(evidence.values())[:6])
                 + ". Verify source labels and event times before escalation.",
                 {"asset_id": asset}, "high")
