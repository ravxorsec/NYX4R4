"""Scheduled maintenance: retention, session cleanup, expiry handling.

`run_maintenance()` is deterministic and safe to call repeatedly. The server
runs it on a daemon thread (see app.py) when the scheduler is enabled. Tests
call it directly.
"""
from __future__ import annotations

import os
import threading
from datetime import datetime, timedelta, timezone
from typing import Any

from .config import settings
from .db import get_db, unj
from .security import audit, utcnow


def _iso(dt: datetime) -> str:
    return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def run_maintenance(now: datetime | None = None, check_updates: bool = False) -> dict[str, Any]:
    db = get_db()
    now = now or datetime.now(timezone.utc)
    summary: dict[str, Any] = {"tenants": 0, "events_purged": 0, "alerts_purged": 0,
                               "sessions_purged": 0, "suppressions_purged": 0,
                               "notifications_purged": 0, "authorizations_expired": 0}
    for tenant in db.query("SELECT id, settings_json FROM tenants"):
        tenant_id = tenant["id"]
        summary["tenants"] += 1
        from .watch import check_silence
        try:
            check_silence(tenant_id, now)
        except Exception:
            audit(tenant_id, "scheduler", "monitoring.error", outcome="error")
        t = unj(tenant["settings_json"], {})
        retention_days = int(t.get("retention_days", settings.retention_days) or settings.retention_days)
        cutoff = _iso(now - timedelta(days=retention_days))

        db.execute("DELETE FROM fingerprint_history WHERE tenant_id=? AND last_seen<?",(tenant_id,cutoff))
        from .signals import drain
        try:
            drain(tenant_id)
        except Exception:
            audit(tenant_id,"scheduler","signals.replay.error",outcome="error")
        from .archive import rotate
        from .safeguards import read
        with db.tx() as conn:
            lifecycle=read(conn,tenant_id,"lifecycle",{})
        alert_cutoff=_iso(now-timedelta(days=lifecycle.get("alerts",retention_days)))
        if lifecycle:
            # Case and audit dates are review thresholds. Never break the chain or erase evidence.
            review={}
            for name,query in (
                ("cases","SELECT count(*) FROM incidents WHERE tenant_id=? AND closed_at<? AND status IN ('closed','resolved')"),
                ("audit","SELECT count(*) FROM audit_events WHERE tenant_id=? AND ts<?")):
                review[name]=db.required(query.replace("count(*)","count(*) AS n"),(tenant_id,_iso(now-timedelta(days=lifecycle[name]))))["n"]
            from .safeguards import write
            with db.tx() as conn:
                write(conn,tenant_id,"review_due",review)
            cur=db.execute("DELETE FROM events WHERE tenant_id=? AND event_type='honeypot_hit' AND ingest_at<?"
                           " AND NOT EXISTS (SELECT 1 FROM alert_events WHERE event_id=CAST(events.id AS TEXT))",
                           (tenant_id,_iso(now-timedelta(days=lifecycle["captures"]))))
            summary["captures_purged"]=summary.get("captures_purged",0)+cur.rowcount
        events_deleted = rotate(db, tenant_id, cutoff, now)
        cur = db.execute(
            "DELETE FROM alerts WHERE tenant_id=? AND status IN ('closed','resolved','false_positive')"
            " AND last_seen < ? AND NOT EXISTS (SELECT 1 FROM incident_alerts WHERE alert_id=alerts.id)", (tenant_id, alert_cutoff))
        alerts_deleted = cur.rowcount or 0

        # Remove links that point at deleted alerts.
        db.execute("DELETE FROM alert_events WHERE alert_id NOT IN (SELECT id FROM alerts)")
        db.execute("DELETE FROM incident_alerts WHERE alert_id NOT IN (SELECT id FROM alerts)")

        cur = db.execute("DELETE FROM suppressions WHERE tenant_id=? AND expires_at IS NOT NULL AND expires_at < ?",
                         (tenant_id, utcnow()))
        sup_deleted = cur.rowcount or 0
        cur = db.execute("DELETE FROM notification_channels WHERE tenant_id=? AND created_at < ?",
                         (tenant_id, _iso(now - timedelta(days=30))))
        notif_deleted = cur.rowcount or 0
        cur = db.execute(
            "UPDATE red_authorizations SET status='expired' WHERE tenant_id=? AND status='active' AND expires_at < ?",
            (tenant_id, utcnow()))
        auth_expired = cur.rowcount or 0

        summary["events_purged"] += events_deleted
        summary["alerts_purged"] += alerts_deleted
        summary["suppressions_purged"] += sup_deleted
        summary["notifications_purged"] += notif_deleted
        summary["authorizations_expired"] += auth_expired

        if events_deleted or alerts_deleted:
            audit(tenant_id, "scheduler", "maintenance.retention", detail={
                "retention_days": retention_days, "events": events_deleted, "alerts": alerts_deleted})

    cur = db.execute("DELETE FROM sessions WHERE expires_at < ? OR revoked=1", (utcnow(),))
    summary["sessions_purged"] = cur.rowcount or 0
    db.execute("DELETE FROM login_challenges WHERE expires_at < ?", (utcnow(),))

    # Automatic artifact import: files placed in <data>/import are parsed and ingested.
    summary["artifacts_imported"] = 0
    summary["artifacts_failed"] = 0
    try:
        from .autoimport import import_drop_folder
        drop = import_drop_folder()
        if drop.get("error"):
            summary["artifacts_error"] = drop["error"]
        summary["artifacts_imported"] = drop.get("imported", 0)
        summary["artifacts_failed"] = drop.get("failed", 0)
    except Exception as exc:  # never break retention on one bad drop
        summary["artifacts_error"] = str(exc)[:200]

    # Optional weekly GitHub release check. Off by default for direct callers;
    # the background scheduler enables it so a running server checks every 7 days.
    if check_updates:
        try:
            from .updater import weekly_update_check
            update = weekly_update_check()
            summary["update_check"] = {"skipped": bool(update.get("skipped")),
                                        "latest": (update.get("last") or {}).get("latest_version")
                                        if update.get("skipped") else update.get("latest_version"),
                                        "available": (update.get("last") or {}).get("update_available")
                                        if update.get("skipped") else update.get("update_available"),
                                        "error": update.get("error")}
        except Exception as exc:  # update check must never break maintenance
            summary["update_check"] = {"error": str(exc)[:200]}
    from .paging import deliver
    deliver()
    from .drills import scheduled
    for kind in ("restore","validation"):
        if os.getenv("NYX4R4_DRILL_"+kind.upper()) != "1":
            continue
        for tenant in db.query("SELECT id FROM tenants WHERE status='active' ORDER BY id"):
            scheduled(tenant["id"],_iso(now)[:10],kind)
            if kind=="restore":
                break
    return summary


class Scheduler:
    """Daemon thread that calls run_maintenance every `interval` seconds."""

    def __init__(self, interval: int | None = None) -> None:
        self.interval = max(30, interval or settings.maintenance_interval)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.last_run: str | None = None
        self.last_summary: dict[str, Any] | None = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="nyx4r4-scheduler", daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        # Wait one interval first so startup is never blocked by cleanup.
        while not self._stop.wait(self.interval):
            try:
                self.last_summary = run_maintenance(check_updates=settings.check_updates)
                self.last_run = utcnow()
            except Exception as exc:  # never kill the scheduler loop
                print(f"[scheduler] maintenance failed: {exc}")

    def stop(self) -> None:
        self._stop.set()
        if self._thread and self._thread is not threading.current_thread():
            self._thread.join(timeout=2)


scheduler = Scheduler()


def stop_scheduler() -> None:
    scheduler.stop()
