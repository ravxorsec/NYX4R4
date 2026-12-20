"""Behavioural analytics (UEBA-lite).

Interpretable, deterministic checks over the event store. No opaque model.
Each check explains itself, uses the same match shape as a detection rule, and
goes through the same risk fusion, dedup, and suppression path.

Checks in this build:
  * new source IP for a user who already has history (possible credential misuse)
  * successful login during off-hours (00:00-04:59 UTC)
  * successful login to an identity marked dormant
  * one user authenticating to many distinct hosts in a short window
  * a process never seen before on a host with history (rare process)
  * an event-rate spike for one host (possible scan, loop, or flood)
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from .db import get_db, unj
from .detection import _entity_key, _extract_entity

OFF_HOURS_START = 0
OFF_HOURS_END = 5
FANOUT_WINDOW_SECONDS = 900
FANOUT_HOST_THRESHOLD = 4
MIN_PRIOR_IPS_FOR_NOVELTY = 2
RARE_PROCESS_MIN_HISTORY = 30
SPIKE_WINDOW_SECONDS = 300
SPIKE_THRESHOLD = 200


def enabled(tenant_id: str) -> bool:
    db = get_db()
    tenant = db.one("SELECT settings_json FROM tenants WHERE id=?", (tenant_id,))
    if not tenant:
        return False
    return bool(unj(tenant["settings_json"], {}).get("ueba_enabled", True))


def _match(rule_key: str, name: str, level: str, confidence: float, entity: dict[str, str],
           event: dict[str, Any], description: str, response: str, attack: list[str],
           falsepositives: list[str]) -> dict[str, Any]:
    return {
        "rule_key": rule_key, "name": name, "level": level, "confidence": confidence,
        "attack": attack, "entity": entity, "count": 1, "event_id": event.get("event_id"),
        "dedup_key": f"{rule_key}|{_entity_key(entity)}", "description": description,
        "response": response, "falsepositives": falsepositives, "data_source": "ueba",
    }


def _prior_view(tenant_id: str, username: str, row_id: int, current_ip: Any) -> dict[str, Any]:
    """History for a user, excluding the event currently being evaluated."""
    db = get_db()
    row = db.required(
        "SELECT COUNT(DISTINCT json_extract(normalized_json,'$.source.ip')) AS ips,"
        " MAX(json_extract(normalized_json,'$.source.ip')=?) AS known FROM events"
        " WHERE tenant_id=? AND event_type='auth_success' AND json_valid(normalized_json) AND id<?"
        " AND json_extract(normalized_json,'$.user.name')=?",
        (current_ip, tenant_id, row_id, username),
    )
    return {"unique_ips": row["ips"], "known": bool(row["known"])}


def behavioral_matches(tenant_id: str, event: dict[str, Any], row_id: int) -> list[dict[str, Any]]:
    if not enabled(tenant_id):
        return []
    event_type = (event.get("event") or {}).get("type") or ""
    if event_type == "process_start":
        return _process_matches(tenant_id, event, row_id)
    if event_type != "auth_success":
        return []
    user = (event.get("user") or {}).get("name")
    if not user:
        return []
    matches: list[dict[str, Any]] = []
    entity = _extract_entity(event)
    source_ip = (event.get("source") or {}).get("ip")
    host = (event.get("host") or {}).get("name")
    ts_raw = event.get("@timestamp") or ""
    try:
        ts = datetime.fromisoformat(str(ts_raw).replace("Z", "+00:00"))
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        ts = ts.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        ts = None

    prior = _prior_view(tenant_id, user, row_id, source_ip)
    db = get_db()

    # 1. New source IP for a user with existing history.
    if source_ip and not prior["known"] and prior["unique_ips"] >= MIN_PRIOR_IPS_FOR_NOVELTY:
        matches.append(_match(
            "ueba-new-source-ip", f"Successful login to {user} from a new source address",
            "medium", 0.6, entity, event,
            f"{user} signed in from {source_ip}, which was not seen in the user's previous successful logins "
            f"({prior['unique_ips']} known source addresses).",
            "Confirm with the user that this login was expected. If not, reset the credential and review the session.",
            ["T1078"], ["User working from a new network, VPN, or mobile hotspot."],
        ))

    # 2. Off-hours successful login.
    if ts is not None and OFF_HOURS_START <= ts.hour < OFF_HOURS_END:
        matches.append(_match(
            "ueba-off-hours-login", f"Off-hours login for {user}",
            "low", 0.5, entity, event,
            f"{user} signed in at {ts.strftime('%H:%M')} UTC, inside the off-hours window "
            f"({OFF_HOURS_START:02d}:00-{OFF_HOURS_END - 1:02d}:59 UTC).",
            "Check whether the account owner expected to work at this hour and whether the source is trusted.",
            ["T1078"], ["On-call staff, maintenance windows, and staff in other time zones."],
        ))

    # 3. Dormant identity reactivated.
    ident = db.one("SELECT status FROM identities WHERE tenant_id=? AND username=?", (tenant_id, user))
    if ident and ident["status"] == "dormant":
        matches.append(_match(
            "ueba-dormant-account", f"Dormant account {user} signed in",
            "high", 0.75, entity, event,
            f"{user} is marked dormant in the identity inventory but a successful login was recorded.",
            "Confirm the account should be active. If not, disable it and review what the session accessed.",
            ["T1078", "T1078.002"], ["A planned return of a staff member."],
        ))

    # 4. One user authenticating to many hosts in a short window.
    if ts is not None and FANOUT_HOST_THRESHOLD >= 2:
        instant = ts.isoformat()
        rows = db.query(
            "SELECT DISTINCT json_extract(normalized_json,'$.host.name') AS host FROM events"
            " WHERE tenant_id=? AND event_type='auth_success' AND julianday(ts) BETWEEN julianday(?) - ? / 86400.0 AND julianday(?) AND id<?"
            " AND json_extract(normalized_json,'$.user.name')=?", (tenant_id, instant, FANOUT_WINDOW_SECONDS, instant, row_id, user))
        hosts = {str(row["host"]) for row in rows if row["host"]}
        if host:
            hosts.add(str(host))
        if len(hosts) >= FANOUT_HOST_THRESHOLD:
            matches.append(_match(
                "ueba-multi-host-activity", f"{user} authenticated to many hosts quickly",
                "medium", 0.6, entity, event,
                f"{user} has successful logins on {len(hosts)} distinct hosts in the last "
                f"{FANOUT_WINDOW_SECONDS // 60} minutes ({', '.join(sorted(hosts)[:6])}).",
                "Verify whether the user needs access to these hosts. Check for lateral movement and shared credentials.",
                ["T1078", "T1021"], ["Administrators and automation accounts with legitimate fleet access."],
            ))
    return matches


def _process_matches(tenant_id: str, event: dict[str, Any], row_id: int) -> list[dict[str, Any]]:
    host = (event.get("host") or {}).get("name")
    process = (event.get("process") or {}).get("name")
    if not host or not process:
        return []
    db = get_db()
    entity = _extract_entity(event)
    matches: list[dict[str, Any]] = []

    history = db.required(
        "SELECT COUNT(*) c FROM events WHERE tenant_id=? AND id<?"
        " AND json_extract(normalized_json,'$.host.name')=?", (tenant_id, row_id, host))["c"]
    seen = db.required(
        "SELECT COUNT(*) c FROM events WHERE tenant_id=? AND id<? AND event_type='process_start'"
        " AND json_extract(normalized_json,'$.host.name')=?"
        " AND json_extract(normalized_json,'$.process.name')=?", (tenant_id, row_id, host, process))["c"]
    if history >= RARE_PROCESS_MIN_HISTORY and seen == 0:
        matches.append(_match(
            "ueba-rare-process", f"First {process} process on {host}",
            "low", 0.5, entity, event,
            f"{process} has not been seen on {host} before, and the host already has {history} recorded events. "
            "A first-seen process is weak evidence on its own; combine it with parent, path, and signer data.",
            "Check the process path, parent process, and command line. Confirm the software is approved for this host.",
            ["T1204", "T1059"], ["Software updates, one-off administration tools, and user installs."],
        ))

    ts_raw = event.get("@timestamp") or ""
    try:
        ts = datetime.fromisoformat(str(ts_raw).replace("Z", "+00:00"))
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        ts = ts.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        ts = None
    if ts is None:
        return matches
    instant = ts.isoformat()
    recent = db.required(
        "SELECT COUNT(*) c FROM events WHERE tenant_id=? AND id<? AND julianday(ts) BETWEEN julianday(?) - ? / 86400.0 AND julianday(?)"
        " AND json_extract(normalized_json,'$.host.name')=?", (tenant_id, row_id, instant, SPIKE_WINDOW_SECONDS, instant, host))["c"] + 1
    if recent >= SPIKE_THRESHOLD:
        matches.append(_match(
            "anomaly-event-spike", f"Event-rate spike on {host}",
            "medium", 0.55, entity, event,
            f"{host} produced {recent} events in the last {SPIKE_WINDOW_SECONDS // 60} minutes "
            f"(threshold {SPIKE_THRESHOLD}). This can be a scan, a loop, or a flood.",
            "Identify the top event types and processes on the host in this window. Check for a runaway job or scan.",
            ["T1499", "T1046"], ["Backup jobs, package updates, build agents, and monitoring bursts."],
        ))
    return matches
