"""Active network monitoring: flow analysis and anomaly detection.

Agents or network sensors submit flow records to ``POST /api/network/flows``.
The module is deterministic and explainable (no model required):

* beaconing: many flows to the same destination with a regular interval (C2 pattern)
* port scan: many destination ports from one source in a short window
* DNS tunneling / DGA: long or high-entropy DNS labels
* data exfiltration: large outbound transfer to a non-private destination

Each finding is fed back through the normal ingest pipeline. Detection rules
nyx-1029 to nyx-1032 turn findings into alerts, cases, and audit records.
"""
from __future__ import annotations

import ipaddress
import math
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from .security import utcnow

MAX_FLOWS = 500


def _num(value: Any, default: float = 0.0) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return default
    if not math.isfinite(number):
        return default
    return number


def _int(value: Any, default: int = 0, low: int = 0, high: int = 2**31 - 1) -> int:
    try:
        number = int(_num(value, float(default)))
    except (TypeError, ValueError, OverflowError):
        return default
    return max(low, min(high, number))


def _ts(value: Any) -> float | None:
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip()
    if text.replace(".", "", 1).isdigit():
        return float(text)
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


def _private(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return addr.is_private or addr.is_loopback or addr.is_link_local
    except ValueError:
        return False


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = {ch: text.count(ch) for ch in set(text)}
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _clean_flow(item: Any) -> dict[str, Any] | None:
    if not isinstance(item, dict):
        return None
    host = str(item.get("hostname") or item.get("host") or item.get("src_ip") or "unknown")[:120]
    src_ip = str(item.get("src_ip") or item.get("source_ip") or "")[:64]
    dst_ip = str(item.get("dst_ip") or item.get("destination_ip") or item.get("dest_ip") or "")[:64]
    dst_port = _int(item.get("dst_port") if item.get("dst_port") is not None else item.get("destination_port"), 0)
    if dst_port < 0 or dst_port > 65535:
        dst_port = 0
    return {
        "hostname": host, "src_ip": src_ip, "dst_ip": dst_ip, "dst_port": dst_port,
        "protocol": str(item.get("protocol") or "tcp")[:16],
        "domain": str(item.get("domain") or item.get("query") or "")[:300],
        "bytes_out": max(0.0, _num(item.get("bytes_out") if item.get("bytes_out") is not None else item.get("bytes"), 0)),
        "bytes_in": max(0.0, _num(item.get("bytes_in"), 0)),
        "duration": max(0.0, _num(item.get("duration") if item.get("duration") is not None else item.get("duration_seconds"), 0)),
        "ts": _ts(item.get("ts") or item.get("timestamp")),
    }


def analyze(tenant_id: str, flows: Any, *, actor: str = "network-monitor", ingest: bool = True) -> dict[str, Any]:
    if not isinstance(flows, list) or not flows:
        raise ValueError("flows must be a non-empty list")
    if len(flows) > MAX_FLOWS:
        raise ValueError(f"at most {MAX_FLOWS} flows per request")
    cleaned = [f for f in (_clean_flow(item) for item in flows) if f]
    if not cleaned:
        raise ValueError("no valid flow records in request")

    from .pipeline import ingest_event

    flow_results = []
    if ingest:
        for f in cleaned:
            data = {"hostname": f["hostname"], "src_ip": f["src_ip"], "dst_ip": f["dst_ip"],
                    "dst_port": f["dst_port"], "protocol": f["protocol"], "domain": f["domain"],
                    "bytes_out": int(f["bytes_out"]), "bytes_in": int(f["bytes_in"]),
                    "duration": f["duration"]}
            ev = {"event_type": "network_flow", "source": "network-monitor",
                  "ts": utcnow(), "data": data}
            flow_results.append(ingest_event(tenant_id, "network-monitor", ev, actor=actor))

    findings: list[dict[str, Any]] = []
    emitted: set[tuple[str, str]] = set()

    def emit(kind: str, finding: dict[str, Any]) -> None:
        key = (kind, str(finding.get("hostname")) + "|" + str(finding.get("dst_ip")))
        if key in emitted:
            return
        emitted.add(key)
        findings.append({"type": kind, **finding})

    # 1. Beaconing: regular intervals to one destination.
    groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for f in cleaned:
        if f["dst_ip"]:
            groups[(f["hostname"], f["dst_ip"])].append(f)
    for (host, dst), rows in groups.items():
        if _private(dst) or len(rows) < 5:
            continue
        stamps = sorted(f["ts"] for f in rows if f["ts"] is not None)
        if len(stamps) >= 5:
            deltas = [stamps[i + 1] - stamps[i] for i in range(len(stamps) - 1)]
            deltas = [d for d in deltas if d > 0]
            if len(deltas) >= 4:
                mean = sum(deltas) / len(deltas)
                if 2 <= mean <= 86400:
                    var = sum((d - mean) ** 2 for d in deltas) / len(deltas)
                    cv = math.sqrt(var) / mean
                    if cv <= 0.25:
                        emit("network_beacon", {
                            "hostname": host, "dst_ip": dst, "dst_port": rows[0]["dst_port"],
                            "flow_count": len(rows), "interval_seconds": round(mean, 1),
                            "interval_cv": round(cv, 3),
                            "detail": f"{len(rows)} flows to {dst} about every {mean:.0f}s (jitter {cv:.2f})",
                        })
        elif len(rows) >= 10:
            emit("network_beacon", {
                "hostname": host, "dst_ip": dst, "dst_port": rows[0]["dst_port"],
                "flow_count": len(rows), "interval_seconds": None, "interval_cv": None,
                "detail": f"{len(rows)} repeated flows to the same external destination {dst}",
            })

    # 2. Port scan: many destination ports from one source in a short window.
    by_src: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for f in cleaned:
        if f["src_ip"] and f["dst_ip"] and f["dst_port"]:
            by_src[(f["src_ip"], f["dst_ip"])].append(f)
    for (src, dst), rows in by_src.items():
        ports = {f["dst_port"] for f in rows}
        if len(ports) < 15:
            continue
        stamps = sorted(f["ts"] for f in rows if f["ts"] is not None)
        window = (stamps[-1] - stamps[0]) if len(stamps) >= 2 else None
        if window is None or window <= 120:
            emit("network_port_scan", {
                "hostname": rows[0]["hostname"], "src_ip": src, "dst_ip": dst,
                "unique_ports": len(ports), "window_seconds": round(window, 1) if window is not None else None,
                "detail": f"{src} contacted {len(ports)} ports on {dst}"
                          + (f" within {window:.0f}s" if window is not None else ""),
            })

    # 3. DNS tunneling / DGA: long or high-entropy labels.
    dns_seen: set[str] = set()
    for f in cleaned:
        domain = f["domain"].strip().lower().rstrip(".")
        if not domain or domain in dns_seen:
            continue
        dns_seen.add(domain)
        labels = [part for part in domain.split(".") if part]
        longest = max((len(p) for p in labels), default=0)
        encoded = any(len(p) >= 32 and _entropy(p) >= 3.8 for p in labels)
        if longest >= 40 or encoded or (_entropy(labels[0]) >= 4.2 and len(labels[0]) >= 24):
            emit("network_dns_tunnel", {
                "hostname": f["hostname"], "src_ip": f["src_ip"], "dst_ip": f["dst_ip"],
                "domain": domain[:300], "longest_label": longest,
                "entropy": round(_entropy(labels[0]) if labels else 0.0, 2),
                "detail": f"Suspicious DNS name: {domain[:160]}",
            })

    # 4. Large outbound transfer to a non-private destination.
    for f in cleaned:
        if f["dst_ip"] and not _private(f["dst_ip"]) and f["bytes_out"] >= 50 * 1024 * 1024:
            emit("network_exfil", {
                "hostname": f["hostname"], "src_ip": f["src_ip"], "dst_ip": f["dst_ip"],
                "dst_port": f["dst_port"], "bytes_out": int(f["bytes_out"]),
                "detail": f"{f['hostname']} sent {int(f['bytes_out'])} bytes to {f['dst_ip']}",
            })

    alerts = []
    for finding in findings:
        ev = {"event_type": finding["type"], "source": "network-monitor", "ts": utcnow(),
              "data": {k: v for k, v in finding.items() if k not in ("type", "detail")} |
                      {"hostname": finding.get("hostname") or "unknown",
                       "description": finding.get("detail", "")}}
        result = ingest_event(tenant_id, "network-monitor", ev, actor=actor)
        alert_ids = result.get("alerts") or []
        alerts.append({"type": finding["type"], "alert_id": alert_ids[0] if alert_ids else None,
                       "alert_ids": alert_ids, "matches": result.get("matches") or 0,
                       "detail": finding.get("detail")})

    return {"flows_analyzed": len(cleaned), "flow_events": len(flow_results),
            "findings": findings, "alerts": alerts,
            "note": "Flow analysis is deterministic. Raw packets are not captured; "
                    "sensor agents or firewall exporters provide flow records."}
