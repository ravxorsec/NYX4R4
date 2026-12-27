"""Automatic artifact import: format detection, shared ingest, and drop folder.

One code path serves the API route, the MCP tool, the CLI, and the scheduled
drop folder. Every import is parse-only: NYXARA never runs the source tool.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
import threading
import uuid
from datetime import datetime, timezone
from typing import Any

from .config import settings
from .db import get_db
from .parsers import MAX_TEXT, PARSERS, parse_artifact
from .pipeline import ingest_event, queue_release, queue_slot
from .security import audit


class IntakeBusy(ValueError):
    """A transient queue or API budget limit prevented any writes."""


_drop_lock = threading.Lock()


def _archive_name(name: str) -> str:
    # Reserve room for a timestamp, unique prefix and metadata sidecar.
    if len(os.fsencode(name)) <= 180:
        return name
    return hashlib.sha256(os.fsencode(name)).hexdigest() + ".artifact"


TOOL_KEYS = sorted(PARSERS)
TOOL_ALIASES = {
    "nmap": "nmap_text", "nmap-text": "nmap_text", "msf": "msf_log", "metasploit": "msf_log",
    "suricata": "suricata_eve", "zeek": "zeek_conn", "wireshark-csv": "wireshark",
}


def _json_doc(content: str) -> Any:
    try:
        return json.loads(content)
    except (ValueError, RecursionError):
        return None


def _first_line(content: str) -> str:
    for line in content.splitlines():
        if line.strip():
            return line.strip()
    return ""


def detect_tool(content: str) -> tuple[str, float]:
    """Detect the most likely parser key from the content. Returns (key, confidence).

    Returns ("", 0.0) when no format signature matches. The score is the number
    of independent signatures that matched; confidence is capped at 1.0.
    """
    from .review_formats import identify
    if not isinstance(content, str):
        raise ValueError("artifact content must be text")
    if len(content) > MAX_TEXT or len(content.encode("utf-8")) > MAX_TEXT:
        raise ValueError("artifact exceeds the 2 MB import limit")
    text = content.strip()
    if not text:
        return "", 0.0
    lowered = text.lower()
    head = _first_line(text)
    scores: dict[str, float] = {}

    def add(tool: str, points: float) -> None:
        scores[tool] = scores.get(tool, 0.0) + points

    # XML formats.
    if "<nmaprun" in lowered:
        add("nmap_xml", 5)
    if "<report" in lowered or "<results" in lowered:
        if "<result" in lowered and ("<nvt" in lowered or "<threat" in lowered or "cvss" in lowered):
            add("openvas", 5)
        elif "<results" in lowered:
            add("openvas", 2)

    doc = _json_doc(text)
    report = identify(doc)
    if report:
        return report, 1.0
    json_lines = []
    if doc is None and text.lstrip().startswith(("{", "[")):
        for line in text.splitlines():
            line = line.strip().rstrip(",")
            if line.startswith("{"):
                try:
                    json_lines.append(json.loads(line))
                except ValueError:
                    pass
    objects: list[dict[str, Any]] = []
    if isinstance(doc, dict):
        objects.append(doc)
    elif isinstance(doc, list):
        objects.extend(x for x in doc if isinstance(x, dict))
    objects.extend(x for x in json_lines if isinstance(x, dict))

    # JSON-based formats. Check every parsed object (single doc, array items, JSON lines).
    for rec in objects:
        if "hits" in rec and isinstance(rec.get("hits"), dict) and "hits" in rec["hits"]:
            add("elk", 5)
        if "_source" in rec:
            add("elk", 4)
        event_obj = rec.get("Event")
        if isinstance(event_obj, dict):
            add("misp", 5 if "Attribute" in event_obj else 3)
        elif isinstance(event_obj, list):
            add("misp", 4)
        elif isinstance(rec.get("Attribute"), list) or isinstance(rec.get("Object"), list):
            add("misp", 3)
        response = rec.get("response")
        if isinstance(response, list) and response and isinstance(response[0], dict):
            first = response[0]
            if isinstance(first.get("Event"), dict) or "Attribute" in first or "info" in first:
                add("misp", 4)
        if "analysis" in rec and isinstance(rec.get("analysis"), dict):
            add("anyrun", 3)
            if "verdict" in rec["analysis"]:
                add("anyrun", 2)
        if "signatures" in rec and "processes" in rec and "analysis" not in rec:
            add("anyrun", 2)
        if "target" in rec and "signatures" in rec and ("info" in rec or "behavior" in rec or "network" in rec):
            add("cuckoo", 5)
        if isinstance(rec.get("info"), dict) and "score" in rec["info"] and "signatures" in rec:
            add("cuckoo", 2)
        if "results" in rec and isinstance(rec.get("results"), list):
            rows = [r for r in rec["results"] if isinstance(r, dict)]
            if rows and ("_raw" in rows[0] or "_time" in rows[0] or "sourcetype" in rows[0]):
                add("splunk", 4)
            elif rows and ("source" in rows[0] or "destination" in rows[0] or "rule" in rows[0]):
                add("elk", 3)
            else:
                add("splunk", 2)
        if "Rows" in rec and isinstance(rec.get("Rows"), list):
            add("velociraptor", 5)
        if "Source" in rec and "Rows" in rec:
            add("velociraptor", 1)
        if "sid" in rec and ("msg" in rec or "rule" in rec or "priority" in rec):
            add("snort", 4)
        if isinstance(rec.get("rule"), dict) and ("agent" in rec or "full_log" in rec):
            add("ossec", 4)
        if rec.get("event_type") in ("alert", "flow", "dns", "http", "tls", "fileinfo"):
            add("suricata_eve", 4)
        if ("@timestamp" in rec or "timestamp" in rec) and ("source" in rec or "destination" in rec
                                                            or "rule" in rec or "event" in rec):
            add("elk", 3)
        if "Hostname" in rec and ("ProcessName" in rec or "FullPath" in rec or "CommandLine" in rec
                                  or "User" in rec):
            add("velociraptor", 3)
        if isinstance(rec.get("source"), dict) and isinstance(rec.get("destination"), dict) \
                and "Event" not in rec and "hits" not in rec and "results" not in rec:
            add("elk", 2)

    # Text / line-based formats.
    if "event_type" in lowered and '"alert"' in lowered and not scores.get("suricata_eve"):
        add("suricata_eve", 2)
    if "nmap scan report for" in lowered or "starting nmap" in lowered:
        add("nmap_text", 4)
    if "open" in lowered and any(
            line.strip().split("/")[0].isdigit() and ("/tcp" in line or "/udp" in line) and " open " in line
            for line in text.splitlines()[:200]):
        add("nmap_text", 3)
    if "#fields" in lowered and ("id.orig_h" in lowered or "ts\tuid" in lowered or "id.resp_h" in lowered):
        add("zeek_conn", 5)
    if "[**]" in text and ("[1:" in text or "[classification:" in lowered or "[priority:" in lowered):
        add("snort", 5)
    if "** alert " in lowered and "rule:" in lowered:
        add("ossec", 5)
    if "meterpreter" in lowered or "session " in lowered and " opened" in lowered:
        add("msf_log", 3)
    if ("exploit/" in lowered or "auxiliary/" in lowered or "payload/" in lowered) and "msf" in lowered:
        add("msf_log", 2)
    if "verdict:" in lowered and ("malicious" in lowered or "suspicious" in lowered or "no threats" in lowered):
        add("anyrun", 3)
    if "import " in lowered and any(
            api.lower() in lowered for api in ("writeprocessmemory", "createremotethread", "virtualallocex",
                                               "urlDownloadtofile".lower(), "virtualallocex",
                                               "getprocaddress", "system", "execve")):
        add("ghidra", 4)
    if "function " in lowered and " @ 0x" in lowered:
        add("ghidra", 2)

    for line in text.splitlines()[:400]:
        s = line.strip()
        if not s:
            continue
        if " found" in s.lower() and ":" in s and "scan summary" not in s.lower() and s.lower().endswith("found"):
            add("clamav", 3)
            break
    for line in text.splitlines()[:100]:
        s = line.strip()
        if not s or s.startswith(("0x", "error", "warning")):
            continue
        parts = s.split()
        if len(parts) >= 2 and ("/" in parts[-1] or "\\" in parts[-1]) and not s[0].isdigit() and "://" not in s:
            add("yara", 2)
            break
    if "→" in text or "->" in text:
        for line in text.splitlines()[:200]:
            s = line.strip()
            if s and s[0].isdigit() and ("→" in s or "->" in s) and any(
                    proto in s for proto in ("TCP", "UDP", "ICMP", "HTTP", "DNS")):
                add("wireshark", 3)
                break
    if (" ip " in lowered or " ip6 " in lowered) and " > " in text and ("flags [" in lowered or "length" in lowered):
        add("tcpdump", 3)

    # CSV formats.
    if "," in head:
        header = [h.strip().strip('"').lower() for h in head.split(",")]
        hset = set(header)
        if "_ws.col.protocol" in hset or "frame.number" in hset or "ip.src" in hset and "ip.dst" in hset:
            add("wireshark", 5)
        if "event.dataset" in hset and ("rule.name" in hset or "source.ip" in hset):
            add("security_onion", 4)
        if "_time" in hset and ("sourcetype" in hset or "_raw" in hset):
            add("splunk", 5)
        if "@timestamp" in hset and ("source.ip" in hset or "destination.ip" in hset or "rule.name" in hset):
            add("elk", 3)
        if "cvss" in hset and ("oid" in hset or "threat" in hset or "nvt" in hset):
            add("openvas", 5)
        has_date = any(k in hset for k in ("date", "datetime", "timestamp"))
        if has_date and any(k in hset for k in ("description", "message", "path", "url")):
            add("autopsy", 3)

    if not scores:
        return "", 0.0
    # Highest score wins; ties go to the earlier tool key for determinism.
    best = max(scores.items(), key=lambda kv: (kv[1], -TOOL_KEYS.index(kv[0])))
    return best[0], min(1.0, round(best[1] / 4.0, 2))


def resolve_tool(tool: str | None, content: str) -> tuple[str, str, float]:
    """Return (tool_to_use, detected_tool, confidence). Raises ValueError on 'auto' miss."""
    requested = (tool or "").strip() or "auto"
    if requested == "auto":
        detected, confidence = detect_tool(content)
        if not detected:
            raise ValueError("could not detect the artifact format; choose the tool explicitly "
                             f"({', '.join(TOOL_KEYS)})")
        return detected, detected, confidence
    requested = TOOL_ALIASES.get(requested.lower(), requested)
    return requested, requested, 1.0


def import_artifact_content(tenant_id: str, tool: str | None, content: str, target: str | None = None,
                            *, actor: str = "artifact:auto", source_prefix: str = "artifact",
                            api_intake: bool = True) -> dict[str, Any]:
    """Parse (with auto-detection when tool is 'auto') and ingest. Raises ValueError on bad input."""
    resolved, detected, confidence = resolve_tool(tool, content)
    events, notes = parse_artifact(resolved, content, target)
    if not queue_slot(settings.ingest_queue_limit):
        raise IntakeBusy("ingest queue full; retry later")
    results = []
    try:
        if api_intake:
            from .operations import reserve
            if not reserve(tenant_id, len(events)):
                audit(tenant_id, actor, "ingest.quota", outcome="denied",
                      detail={"count": len(events), "tool": resolved})
                raise IntakeBusy("tenant API intake limit reached")
        for event in events:
            event.setdefault("source", f"{source_prefix}:{resolved}")
            results.append(ingest_event(tenant_id, event["source"], event, actor=actor))
    finally:
        queue_release()
    alert_ids = sorted({aid for r in results for aid in r.get("alerts", []) if aid})
    return {
        "content_sha256": hashlib.sha256(content.encode("utf-8")).hexdigest(),
        "tool": resolved,
        "detected_tool": detected,
        "confidence": confidence,
        "parsed": len(events),
        "ingested": len(results),
        "alert_ids": alert_ids,
        "notes": notes,
        "executes_tools": False,
    }


def import_drop_folder(tenant_id: str | None = None) -> dict[str, Any]:
    """Import files placed in <data>/import. Done files move to done/, errors to failed/."""
    if not _drop_lock.acquire(blocking=False):
        return {"imported": 0, "failed": 0, "files": [], "error": "Drop import already running"}
    try:
        return _process_drop(tenant_id)
    finally:
        _drop_lock.release()


def _process_drop(tenant_id: str | None) -> dict[str, Any]:
    drop = settings.import_dir
    done = drop / "done"
    failed = drop / "failed"
    summary: dict[str, Any] = {"imported": 0, "failed": 0, "files": []}
    if any(p.is_symlink() or (p.exists() and not p.is_dir()) for p in (drop, done, failed)):
        return {**summary, "error": "Use local import and archive directories without symlinks"}
    drop.mkdir(mode=0o700, parents=True, exist_ok=True)
    candidates = sorted(p for p in drop.iterdir()
                        if not p.is_symlink() and p.is_file() and not p.name.startswith(".") and p.suffix.lower() not in (".tmp", ".part"))
    if not candidates:
        return summary
    db = get_db()
    if tenant_id is None:
        tenant_id = db.single_active_tenant()
        if tenant_id is None:
            return {**summary, "error": "Shared drop disabled. Import through a tenant-scoped API key."}
    elif not db.one("SELECT id FROM tenants WHERE id=? AND status='active'", (tenant_id,)):
        return {**summary, "error": "no active tenant"}
    # A broken archive configuration must stop the pass before the first write.
    try:
        for directory in (done, failed):
            directory.mkdir(mode=0o700, exist_ok=True)
            if not os.access(directory, os.W_OK | os.X_OK) or directory.stat().st_dev != drop.stat().st_dev:
                return {**summary, "error": "Archives must be writable on the import filesystem"}
    except OSError:
        return {**summary, "error": "Cannot prepare import archives"}
    for path in candidates:
        name = path.name.encode("utf-8", "backslashreplace").decode("utf-8")
        archive_name = _archive_name(path.name)
        try:
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            with os.fdopen(os.open(path, flags), "rb") as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise ValueError("import requires a regular unlinked file")
                raw = stream.read(MAX_TEXT + 1)
            if len(raw) > MAX_TEXT:
                raise ValueError("file exceeds the 2 MB import limit")
            content = raw.decode("utf-8-sig")
            result = import_artifact_content(tenant_id, "auto", content, None,
                                             actor="drop", source_prefix="artifact", api_intake=False)
            result["file_sha256"] = hashlib.sha256(raw).hexdigest()
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            dest = done / f"{stamp}-{uuid.uuid4().hex}-{archive_name}"
            path.replace(dest)
            with dest.with_name(dest.name + ".result.json").open("x", encoding="utf-8") as receipt:
                json.dump({"file": name, **result}, receipt, indent=2)
            audit(tenant_id, "drop", "artifact.drop.import", target=name,
                  detail={"tool": result["tool"], "parsed": result["parsed"],
                          "ingested": result["ingested"], "alerts": len(result["alert_ids"])})
            summary["imported"] += 1
            summary["files"].append({"file": name, "tool": result["tool"], "ingested": result["ingested"],
                                     "alert_ids": result["alert_ids"]})
        except IntakeBusy as exc:
            # No writes were attempted. Leave all pending files for the next pass.
            summary["error"] = str(exc)
            break
        except Exception as exc:  # keep going with other files
            try:
                dest = failed / archive_name
                if os.path.lexists(dest) or os.path.lexists(dest.with_name(dest.name + ".error.txt")):
                    dest = failed / f"{uuid.uuid4().hex}-{archive_name}"
                path.replace(dest)
                with dest.with_name(dest.name + ".error.txt").open("x", encoding="utf-8") as error_file:
                    error_file.write(str(exc) + "\n")
            except OSError:
                pass
            audit(tenant_id, "drop", "artifact.drop.failed", target=name,
                  outcome="error", detail={"error": str(exc)[:300]})
            summary["failed"] += 1
            summary["files"].append({"file": name, "error": str(exc)})
    return summary


def describe_detection() -> dict[str, Any]:
    single = get_db().single_active_tenant() is not None
    if not single:
        note = "Shared drop folder disabled. Use the console or a tenant-scoped key for this import."
    elif settings.scheduler_enabled:
        note = "The maintenance scheduler processes saved files in the drop folder."
    else:
        note = "The scheduler is off. An administrator can run maintenance to process the drop folder."
    return {"tool": "auto", "description": "auto-detect the tool format from the content", "parses": True,
            "executes": False, "supported": TOOL_KEYS, "max_bytes": MAX_TEXT,
            "drop_folder": str(settings.import_dir) if single else "", "note": note}
