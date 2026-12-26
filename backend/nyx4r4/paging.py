"""Bounded critical-alert delivery to an operator-run local paging relay."""

import http.client
import os
from .db import get_db, j, unj
from .security import audit


def deliver():
    port = os.getenv("NYX4R4_PAGER_PORT")
    if not port or not port.isdigit() or not 1 <= int(port) <= 65535:
        return
    db = get_db()
    rows = db.query("""SELECT id,tenant_id,config_json FROM notification_channels
        WHERE kind='in_app' AND name='alert-queue' AND created_at>=strftime('%Y-%m-%dT%H:%M:%SZ','now','-15 minutes')
        AND json_extract(config_json,'$.severity')='critical'
        AND json_extract(config_json,'$.paged') IS NULL ORDER BY created_at DESC LIMIT 5""")
    for row in rows:
        alert_id = unj(row["config_json"], {})["alert_id"]
        client = http.client.HTTPConnection("127.0.0.1", int(port), timeout=2)
        delivered = False
        try:
            client.request(
                "POST",
                "/alerts",
                j({"alert_id": alert_id, "severity": "critical"}),
                {"Content-Type": "application/json", "Idempotency-Key": alert_id},
            )
            delivered = 200 <= client.getresponse().status < 300
        except (OSError, http.client.HTTPException):
            pass
        finally:
            client.close()
        if delivered:
            db.execute(
                "UPDATE notification_channels SET config_json=json_set(config_json,'$.paged',1) WHERE id=? AND tenant_id=?",
                (row["id"], row["tenant_id"]),
            )
        audit(
            row["tenant_id"],
            "scheduler",
            "pager.delivery",
            target=alert_id,
            outcome="success" if delivered else "error",
        )
