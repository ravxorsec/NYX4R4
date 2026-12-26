"""Parsers for output from common security tools.

NYXARA does NOT execute these tools. It parses artifacts you already have
(nmap, tcpdump, Wireshark/tshark, Zeek, Suricata, Snort, OSSEC/Wazuh,
Security Onion, Splunk, ELK, OpenVAS, YARA, ClamAV, MISP, Any.run, Cuckoo,
Velociraptor, Autopsy, Ghidra, Metasploit) and turns them into events for the
normal pipeline, so existing detections, risk scoring, intel matching, and
the asset graph apply.

Why no execution: running an active scanner, sandbox, or exploitation
framework from a web console would be an offensive capability without the
red-mode gates. Captured output is evidence; parsing it is defensive.
"""
from __future__ import annotations

import csv
import io
import json
import re
from defusedxml import ElementTree as ET
from datetime import datetime, timezone
from typing import Any, Callable

from .review_formats import FORMATS

MAX_EVENTS = 500
MAX_TEXT = 2_000_000

# APIs that usually deserve a closer look in a static-analysis export.
RISKY_APIS: dict[str, tuple[str, int]] = {
    # Windows process injection / memory
    "WriteProcessMemory": ("process memory write (injection)", 7),
    "CreateRemoteThread": ("remote thread creation (injection)", 7),
    "VirtualAllocEx": ("remote memory allocation (injection)", 6),
    "OpenProcess": ("process handle access", 4),
    "NtUnmapViewOfSection": ("process hollowing indicator", 7),
    "SetWindowsHookEx": ("global hook (keylogging indicator)", 6),
    "GetAsyncKeyState": ("keystroke capture", 7),
    "IsDebuggerPresent": ("anti-debug check", 4),
    # Loader / downloader
    "LoadLibraryA": ("dynamic library loading", 4),
    "LoadLibraryW": ("dynamic library loading", 4),
    "GetProcAddress": ("dynamic symbol resolution", 4),
    "InternetOpen": ("HTTP client (downloader indicator)", 6),
    "InternetOpenUrl": ("HTTP client (downloader indicator)", 6),
    "URLDownloadToFile": ("file download (downloader indicator)", 7),
    "WinHttpOpen": ("HTTP client (downloader indicator)", 5),
    "WinExec": ("process execution", 5),
    "ShellExecute": ("process execution", 5),
    "CreateProcess": ("process execution", 5),
    "CreateService": ("service creation (persistence indicator)", 6),
    "RegSetValueEx": ("registry write (persistence indicator)", 5),
    # Crypto / impact
    "CryptEncrypt": ("data encryption (ransomware indicator)", 7),
    "CryptGenKey": ("key generation", 4),
    # Linux / ELF
    "execve": ("process execution", 5),
    "system": ("shell command execution", 5),
    "popen": ("shell command execution", 5),
    "ptrace": ("process tracing (debugging/injection)", 6),
    "socket": ("network socket", 3),
    "connect": ("outbound connection", 3),
}

# Metasploit / exploitation framework log patterns (for authorised tests and lab logs).
MSF_PATTERNS: list[tuple[str, str, int]] = [
    (r"session\s+\d+\s+opened", "Exploitation framework session opened", 8),
    (r"meterpreter", "Exploitation framework Meterpreter activity", 8),
    (r"exploit/", "Exploitation framework exploit module referenced", 6),
    (r"auxiliary/", "Exploitation framework auxiliary module referenced", 5),
    (r"payload/", "Exploitation framework payload referenced", 5),
    (r"sending stage", "Exploitation framework stage delivery", 7),
    (r"started reverse tcp handler", "Reverse handler started", 5),
    (r"exploit completed", "Exploit module run completed", 6),
]

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
ISO_TS = "%Y-%m-%dT%H:%M:%SZ"


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _event(event_type: str, source: str, data: dict[str, Any], severity: int = 0, ts: str | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"event_type": event_type, "source": source, "severity": severity, "data": data}
    if ts:
        out["ts"] = ts
    return out


# ------------------------------------------------------------------ nmap
def _parse_xml(content: str) -> Any:
    # Nmap routinely emits a bare nmaprun declaration. Permit no external or internal subsets.
    if len(content) > MAX_TEXT or "\x00" in content:
        raise ValueError("invalid XML size or encoding")
    content = re.sub(r"<!DOCTYPE\s+nmaprun\s*>", "", content, count=1)
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", content, re.IGNORECASE):
        raise ValueError("XML entities and DTDs are disabled")
    return ET.fromstring(content, forbid_dtd=True)


def parse_nmap_xml(content: str, target: str | None = None) -> tuple[list[dict], list[str]]:
    events: list[dict] = []
    notes: list[str] = []
    try:
        root = _parse_xml(content)
    except ET.ParseError as exc:
        raise ValueError(f"invalid nmap XML: {exc}")
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") == "down":
            continue
        ip = ""
        for addr in host.findall("address"):
            if addr.get("addrtype") in ("ipv4", "ipv6"):
                ip = addr.get("addr", "")
                break
        host_name = target or ip
        for hn in host.findall("hostnames/hostname"):
            if hn.get("name"):
                host_name = hn.get("name")
                break
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            service = port.find("service")
            svc_name = service.get("name", "unknown") if service is not None else "unknown"
            product = " ".join(x for x in [
                service.get("product", "") if service is not None else "",
                service.get("version", "") if service is not None else "",
            ] if x)
            events.append(_event("asset_service", "artifact:nmap_xml", {
                "hostname": host_name, "dst_ip": ip, "port": int(port.get("portid", 0)),
                "protocol": port.get("protocol", "tcp"), "service": svc_name, "product": product,
                "scan": {"tool": "nmap", "state": "open"},
            }, severity=2))
            if len(events) >= MAX_EVENTS:
                notes.append(f"event limit {MAX_EVENTS} reached; remaining ports were not imported")
                return events, notes
    if not events:
        notes.append("no open ports found in the nmap XML")
    return events, notes


NMAP_TEXT_RE = re.compile(r"^(\d+)/(tcp|udp)\s+open\s+(\S+)\s*(.*)$")
NMAP_HOST_RE = re.compile(r"^Nmap scan report for\s+(\S+)(?:\s+\(([^)]+)\))?")


def parse_nmap_text(content: str, target: str | None = None) -> tuple[list[dict], list[str]]:
    events: list[dict] = []
    notes: list[str] = []
    current_name = target or ""
    current_ip = ""
    for line in content.splitlines():
        m = NMAP_HOST_RE.match(line.strip())
        if m:
            first, second = m.group(1), m.group(2)
            if second:
                current_name, current_ip = first, second
            elif IP_RE.fullmatch(first):
                current_name, current_ip = target or first, first
            else:
                current_name, current_ip = first, ""
            continue
        p = NMAP_TEXT_RE.match(line.strip())
        if p:
            port, proto, svc, rest = p.groups()
            events.append(_event("asset_service", "artifact:nmap_text", {
                "hostname": current_name or current_ip or target or "unknown",
                "dst_ip": current_ip, "port": int(port), "protocol": proto, "service": svc,
                "product": rest.strip(), "scan": {"tool": "nmap", "state": "open"},
            }, severity=2))
            if len(events) >= MAX_EVENTS:
                notes.append(f"event limit {MAX_EVENTS} reached")
                break
    if not events:
        notes.append("no open ports found; use 'nmap -oX' XML or standard text output with 'open' lines")
    return events, notes


# ------------------------------------------------------------------ tcpdump
TCPDUMP_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+IP6?\s+"
    r"(\S+?)(?:\.(\d+))?\s+>\s+(\S+?)(?:\.(\d+))?:\s*(.*)$"
)
TCPDUMP_ALT_RE = re.compile(
    r"^(\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+IP6?\s+(\S+?)(?:\.(\d+))?\s+>\s+(\S+?)(?:\.(\d+))?:\s*(.*)$"
)


def parse_tcpdump(content: str, target: str | None = None) -> tuple[list[dict], list[str]]:
    events: list[dict] = []
    notes: list[str] = []
    for line in content.splitlines():
        text = line.strip()
        m = TCPDUMP_RE.match(text) or TCPDUMP_ALT_RE.match(text)
        if not m:
            continue
        ts_raw, src, sport, dst, dport, rest = m.groups()
        if not IP_RE.fullmatch(src) or not IP_RE.fullmatch(dst):
            continue
        proto = "tcp" if re.search(r"\bFlags \[|\bFlags \[", rest) else "udp" if "UDP" in rest or "udp" in rest.lower() else "ip"
        flags_match = re.search(r"Flags \[([^\]]+)\]", rest)
        ts = None
        try:
            if len(ts_raw) == 19:
                ts = ts_raw.replace(" ", "T") + "Z"
            elif "." in ts_raw and "-" in ts_raw:
                ts = ts_raw.split(".")[0].replace(" ", "T") + "Z"
        except ValueError:
            ts = None
        events.append(_event("network_connection", "artifact:tcpdump", {
            "hostname": target or src, "src_ip": src, "src_port": int(sport) if sport else None,
            "dst_ip": dst, "dst_port": int(dport) if dport else None, "protocol": proto,
            "flags": flags_match.group(1) if flags_match else "", "summary": rest[:160],
        }, severity=1, ts=ts))
        if len(events) >= MAX_EVENTS:
            notes.append(f"event limit {MAX_EVENTS} reached; use a narrower capture")
            break
    if not events:
        notes.append("no tcpdump lines matched; use text output like: tcpdump -nn -r capture.pcap > out.txt")
    return events, notes


# ------------------------------------------------------------------ Zeek conn.log
OT_PROTOCOLS = {"modbus", "dnp3", "enip", "s7comm", "bacnet", "opcua", "iec104"}


def parse_zeek_conn(content: str, target: str | None = None) -> tuple[list[dict], list[str]]:
    events: list[dict] = []
    notes: list[str] = []
    fields: list[str] = []
    for line in content.splitlines():
        if line.startswith("#fields"):
            fields = line.split("\t")[1:]
            continue
        if not line or line.startswith("#"):
            continue
        if not fields:
            notes.append("Zeek conn.log needs its #fields header line")
            break
        parts = line.split("\t")
        row = dict(zip(fields, parts))
        if len(parts) < len(fields):
            continue
        ts = None
        try:
            ts = _iso(datetime.fromtimestamp(float(row.get("ts", "0")), timezone.utc))
        except (ValueError, OverflowError, OSError):
            ts = None
        services = set(row.get("service", "").lower().split(","))
        if "function" in row and "exception" in row and "unit" in row:
            services.add("modbus")
        ot = sorted(services & OT_PROTOCOLS)
        events.append(_event("ot_observation" if ot else "network_connection", "artifact:zeek_conn", {
            **({"ot_protocol": ot[0], "function": row.get("function", "")[:120],
                "unit": row.get("unit", "")[:32]} if ot else {}),
            "hostname": target or row.get("id.orig_h", "unknown"),
            "src_ip": row.get("id.orig_h"), "src_port": _int(row.get("id.orig_p")),
            "dst_ip": row.get("id.resp_h"), "dst_port": _int(row.get("id.resp_p")),
            "protocol": row.get("proto", ""), "service": row.get("service", ""),
            "bytes_out": _int(row.get("orig_bytes")), "bytes_in": _int(row.get("resp_bytes")),
            "state": row.get("conn_state", ""),
        }, severity=1, ts=ts))
        if len(events) >= MAX_EVENTS:
            notes.append(f"event limit {MAX_EVENTS} reached")
            break
    if not events:
        notes.append("no Zeek connection records found")
    return events, notes


def _int(value: Any) -> int | None:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


# ------------------------------------------------------------------ Suricata eve.json
def parse_suricata_eve(content: str, target: str | None = None) -> tuple[list[dict], list[str]]:
    events: list[dict] = []
    notes: list[str] = []
    skipped = 0
    for line in content.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            skipped += 1
            continue
        if not isinstance(rec, dict):
            skipped += 1
            continue
        protocol = str(rec.get("app_proto") or rec.get("event_type") or "").lower()
        if protocol in OT_PROTOCOLS and rec.get("event_type") != "alert":
            events.append(_event("ot_observation", "artifact:suricata_eve", {
                "hostname": target or rec.get("src_ip"), "src_ip": rec.get("src_ip"),
                "dst_ip": rec.get("dest_ip"), "dst_port": rec.get("dest_port"),
                "ot_protocol": protocol, "protocol": rec.get("proto", "")}, severity=1, ts=rec.get("timestamp")))
            if len(events) >= MAX_EVENTS:
                break
            continue
        if rec.get("event_type") != "alert":
            continue
        alert = rec.get("alert")
        if not isinstance(alert, dict):
            alert = {}
        try:
            sev_num = int(alert.get("severity", 3))
        except (TypeError, ValueError):
            sev_num = 3
        mapped = {1: 8, 2: 6, 3: 4}.get(sev_num, 2)
        events.append(_event("ids_alert", "artifact:suricata_eve", {
            "hostname": target or rec.get("dest_ip") or rec.get("src_ip") or "ids",
            "src_ip": rec.get("src_ip"), "dst_ip": rec.get("dest_ip"),
            "src_port": rec.get("src_port"), "dst_port": rec.get("dest_port"),
            "ids": {"signature": alert.get("signature", ""), "severity": sev_num,
                    "signature_id": alert.get("signature_id"), "category": alert.get("category", "")},
            "proto": rec.get("proto", ""),
        }, severity=mapped, ts=rec.get("timestamp")))
        if len(events) >= MAX_EVENTS:
            notes.append(f"event limit {MAX_EVENTS} reached")
            break
    if skipped:
        notes.append(f"{skipped} line(s) were not valid JSON")
    if not events:
        notes.append("no Suricata alert or industrial protocol records found")
    return events, notes


# ------------------------------------------------------------------ Ghidra / static analysis export
def parse_ghidra(content: str, target: str | None = None) -> tuple[list[dict], list[str]]:
    """Parse an exported list of functions, imports, or strings with API names."""
    events: list[dict] = []
    notes: list[str] = []
    name = target or "sample.bin"
    seen: set[str] = set()
    lowered = content.lower()
    for api, (reason, severity) in RISKY_APIS.items():
        if api.lower() in lowered:
            seen.add(api)
            events.append(_event("ghidra_indicator", "artifact:ghidra", {
                "hostname": target or "static-analysis", "file": {"name": name},
                "symbol": api, "analysis": {"reason": reason, "tool": "ghidra"},
            }, severity=severity))
    lines = [ln.strip() for ln in content.splitlines() if ln.strip()]
    function_count = sum(1 for ln in lines if ln.lower().startswith(("function", "func")) or " @ " in ln)
    events.append(_event("ghidra_artifact", "artifact:ghidra", {
        "hostname": target or "static-analysis", "file": {"name": name},
        "analysis": {"lines": len(lines), "functions": function_count,
                     "risky_symbols": sorted(seen), "tool": "ghidra"},
    }, severity=1))
    if not seen:
        notes.append("no high-interest API names were found in the export")
    notes.append("symbol matching is name-based; confirm xrefs in Ghidra before drawing conclusions")
    return events[:MAX_EVENTS], notes


# ------------------------------------------------------------------ Metasploit / exploitation log
def parse_msf_log(content: str, target: str | None = None) -> tuple[list[dict], list[str]]:
    events: list[dict] = []
    notes: list[str] = []
    for line in content.splitlines():
        text = line.strip()
        if not text:
            continue
        for pattern, label, severity in MSF_PATTERNS:
            if re.search(pattern, text, re.IGNORECASE):
                ips = IP_RE.findall(text)
                events.append(_event("exploit_attempt", "artifact:msf_log", {
                    "hostname": target or (ips[-1] if ips else "lab"),
                    "src_ip": ips[0] if ips else None, "dst_ip": ips[-1] if len(ips) > 1 else None,
                    "message": text[:500], "activity": label,
                }, severity=severity))
                break
        if len(events) >= MAX_EVENTS:
            notes.append(f"event limit {MAX_EVENTS} reached")
            break
    if not events:
        notes.append("no exploitation framework activity lines matched")
    notes.append("import only logs from systems you own or are authorised to test")
    return events, notes


# ------------------------------------------------------------------ shared helpers
SEVERITY_WORDS = {"critical": 9, "high": 8, "medium": 5, "low": 2, "info": 1, "informational": 1}


def _ci_get(row: dict[str, Any], *names: str) -> Any:
    lowered = {str(k).strip().lower(): v for k, v in row.items()}
    for name in names:
        value = lowered.get(name.lower())
        if value not in (None, ""):
            return value
    return None


def _priority_to_score(priority: int) -> int:
    return {1: 8, 2: 6, 3: 4, 4: 3}.get(priority, 2)


def _soc_severity(value: Any) -> tuple[int, int]:
    """Return (ids_priority 1-4, event severity 0-10) for a SIEM/IDS severity field."""
    if value in (None, ""):
        return 3, 2
    text = str(value).strip().lower()
    if text in SEVERITY_WORDS:
        score = SEVERITY_WORDS[text]
        return (1 if score >= 8 else 2 if score >= 5 else 3), score
    try:
        num = float(text)
    except ValueError:
        return 3, 2
    if 1 <= num <= 4 and num == int(num):
        priority = int(num)
        return priority, _priority_to_score(priority)
    score = max(1, min(10, int(round(num))))
    return (1 if score >= 8 else 2 if score >= 5 else 3), score


def _ts_from_epoch(value: Any) -> str | None:
    try:
        num = float(value)
    except (TypeError, ValueError):
        return None
    if num > 1e14:  # microseconds (Velociraptor / ELK epochs)
        num /= 1e6
    elif num > 1e11:  # milliseconds
        num /= 1e3
    try:
        return _iso(datetime.fromtimestamp(num, timezone.utc))
    except (OverflowError, OSError, ValueError):
        return None


def _json_or_none(content: str) -> Any:
    try:
        return json.loads(content)
    except ValueError:
        return None


def _iter_json_lines(content: str) -> list[dict[str, Any]]:
    rows = []
    for line in content.splitlines():
        line = line.strip().rstrip(",")
        if not line or line in ("[", "]"):
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if isinstance(rec, dict):
            rows.append(rec)
    return rows


def _csv_rows(content: str) -> list[dict[str, str]]:
    text = content.lstrip("\ufeff")
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        return []
    return [{(k or "").strip(): (v if isinstance(v, str) else "") for k, v in row.items()} for row in reader]


def _host_from_target(target: str | None, fallback: str) -> str:
    return target or fallback or "unknown"


# ------------------------------------------------------------------ Wireshark / tshark
WSHARK_TEXT_RE = re.compile(
    r"^\s*(\d+)\s+(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+(\S+)\s*(?:→|->|➜)\s*(\S+)\s+(\S+)\s+\d+\s*(.*)$"
)
WSHARK_PORTS_RE = re.compile(r"(\d+)\s*(?:→|->|➜)\s*(\d+)")


def parse_wireshark(content: str, target: str | None = None) -> tuple[list[dict], list[str]]:
    """Parse tshark/Wireshark packet list text or field CSV export."""
    events: list[dict] = []
    notes: list[str] = []
    rows = _csv_rows(content) if "," in content.splitlines()[0] else []
    if rows:
        for row in rows:
            src = _ci_get(row, "ip.src", "src", "source")
            dst = _ci_get(row, "ip.dst", "dst", "destination")
            if not src or not dst:
                continue
            info = str(_ci_get(row, "_ws.col.Info", "info", "_ws.col.info") or "")
            ts = str(_ci_get(row, "frame.time", "_ws.col.Time", "time", "timestamp") or "")
            proto = str(_ci_get(row, "_ws.col.Protocol", "protocol", "frame.protocols") or "").split(":")[-1]
            sport = _int(_ci_get(row, "tcp.srcport", "udp.srcport", "srcport"))
            dport = _int(_ci_get(row, "tcp.dstport", "udp.dstport", "dstport"))
            events.append(_event("network_connection", "artifact:wireshark", {
                "hostname": target or src, "src_ip": src, "src_port": sport, "dst_ip": dst,
                "dst_port": dport, "protocol": proto.lower() or "ip", "summary": info[:200],
                "tool": "wireshark",
            }, severity=1, ts=_iso_from_text(ts)))
            if len(events) >= MAX_EVENTS:
                notes.append(f"event limit {MAX_EVENTS} reached; export a narrower time range")
                break
        if not events:
            notes.append("CSV had no ip.src/ip.dst columns; export with tshark -T fields -E header=y")
        return events, notes

    for line in content.splitlines():
        m = WSHARK_TEXT_RE.match(line)
        if not m:
            continue
        _num, ts_raw, src, dst, proto, rest = m.groups()
        src = src.split(":")[0] if not IP_RE.fullmatch(src) else src
        dst = dst.split(":")[0] if not IP_RE.fullmatch(dst) else dst
        if not IP_RE.fullmatch(src) or not IP_RE.fullmatch(dst):
            continue
        ports = WSHARK_PORTS_RE.search(rest)
        events.append(_event("network_connection", "artifact:wireshark", {
            "hostname": target or src, "src_ip": src, "dst_ip": dst,
            "src_port": int(ports.group(1)) if ports else None,
            "dst_port": int(ports.group(2)) if ports else None,
            "protocol": proto.lower(), "summary": re.sub(r"^\d+\s*(?:→|->)\s*\d+\s*", "", rest)[:200],
            "tool": "wireshark",
        }, severity=1, ts=_iso_from_text(ts_raw)))
        if len(events) >= MAX_EVENTS:
            notes.append(f"event limit {MAX_EVENTS} reached; export a narrower time range")
            break
    if not events:
        notes.append("no tshark packet lines matched; export text with: tshark -r file.pcap -t ad")
    return events, notes


def _iso_from_text(value: str) -> str | None:
    text = (value or "").strip()
    if not text:
        return None
    m = re.match(r"^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})", text)
    if m:
        return f"{m.group(1)}T{m.group(2)}Z"
    return None


# ------------------------------------------------------------------ Snort
SNORT_FAST_RE = re.compile(
    r"^\[\*\*\] \[(\d+):(\d+):(\d+)\] (.*?) \[\*\*\]"
    r"(?: \[Classification: (.*?)\])?(?: \[Priority: (\d+)\])?"
    r"\s+(\d{2}/\d{2}-\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+(\S+?):(\d+)\s*->\s*(\S+?):(\d+)\s+(\S+)"
)


def parse_snort(content: str, target: str | None = None) -> tuple[list[dict], list[str]]:
    """Parse Snort fast alert log text or alert_json JSON lines."""
    events: list[dict] = []
    notes: list[str] = []
    year = datetime.now(timezone.utc).year

    def add(data: dict[str, Any], severity: int, ts: str | None) -> None:
        events.append(_event("ids_alert", "artifact:snort", data, severity=severity, ts=ts))

    for rec in _iter_json_lines(content):
        if not (_ci_get(rec, "msg", "rule") and (_ci_get(rec, "sid") or _ci_get(rec, "src_ip"))):
            continue
        priority = _int(_ci_get(rec, "priority")) or 3
        try:
            ts = _ts_from_epoch(_ci_get(rec, "timestamp")) or _iso_from_text(str(_ci_get(rec, "timestamp") or ""))
        except Exception:
            ts = None
        add({
            "hostname": target or str(_ci_get(rec, "dst_ip") or "snort"),
            "src_ip": _ci_get(rec, "src_ip"), "dst_ip": _ci_get(rec, "dst_ip"),
            "src_port": _int(_ci_get(rec, "src_port")), "dst_port": _int(_ci_get(rec, "dst_port")),
            "proto": _ci_get(rec, "proto"),
            "ids": {"tool": "snort", "signature": str(_ci_get(rec, "msg") or ""),
                    "signature_id": _int(_ci_get(rec, "sid")), "gid": _int(_ci_get(rec, "gid")),
                    "rev": _int(_ci_get(rec, "rev")), "severity": priority, "priority": priority,
                    "classification": _ci_get(rec, "class", "classification")},
        }, _priority_to_score(priority), ts)
        if len(events) >= MAX_EVENTS:
            notes.append(f"event limit {MAX_EVENTS} reached")
            break
    if events:
        return events, notes

    for line in content.splitlines():
        m = SNORT_FAST_RE.match(line.strip())
        if not m:
            continue
        gid, sid, rev, msg, classification, priority_raw, ts_raw, src, sport, dst, dport, proto = m.groups()
        priority = int(priority_raw) if priority_raw else 3
        ts = None
        try:
            mm, dd = ts_raw[:2], ts_raw[3:5]
            clock = ts_raw.split("-", 1)[1].split(".")[0]
            ts = f"{year}-{mm}-{dd}T{clock}Z"
        except (IndexError, ValueError):
            ts = None
        add({
            "hostname": target or dst or "snort",
            "src_ip": src, "dst_ip": dst, "src_port": int(sport), "dst_port": int(dport),
            "proto": proto.lower(),
            "ids": {"tool": "snort", "signature": msg.strip(), "signature_id": int(sid),
                    "gid": int(gid), "rev": int(rev), "severity": priority, "priority": priority,
                    "classification": (classification or "").strip()},
        }, _priority_to_score(priority), ts)
        if len(events) >= MAX_EVENTS:
            notes.append(f"event limit {MAX_EVENTS} reached")
            break
    if not events:
        notes.append("no Snort alerts matched; use fast alert log text or alert_json output")
    return events, notes


# ------------------------------------------------------------------ OSSEC / Wazuh
OSSEC_LEVEL = [(12, 9), (10, 8), (7, 6), (5, 4), (3, 2)]


def _ossec_score(level: int) -> int:
    for threshold, score in OSSEC_LEVEL:
        if level >= threshold:
            return score
    return 1


def parse_ossec(content: str, target: str | None = None) -> tuple[list[dict], list[str]]:
    """Parse OSSEC/Wazuh alert JSON lines or alerts.log text."""
    events: list[dict] = []
    notes: list[str] = []

    def add(host: str, rule_id: Any, level: int, description: str, src_ip: str | None,
            message: str, ts: str | None, groups: list[str] | None = None) -> None:
        events.append(_event("hids_alert", "artifact:ossec", {
            "hostname": target or host or "ossec", "src_ip": src_ip,
            "hids": {"tool": "ossec", "rule_id": str(rule_id or ""), "level": int(level),
                     "description": description[:300], "groups": groups or []},
            "message": message[:500],
        }, severity=_ossec_score(int(level)), ts=ts))

    for rec in _iter_json_lines(content):
        rule = rec["rule"] if isinstance(rec.get("rule"), dict) else {}
        if not rule and not rec.get("full_log"):
            continue
        agent = rec["agent"] if isinstance(rec.get("agent"), dict) else {}
        level = _int(rule.get("level")) or 0
        groups = rule["groups"] if isinstance(rule.get("groups"), list) else []
        ts = _iso_from_text(str(rec.get("timestamp") or ""))
        add(str(agent.get("name") or agent.get("id") or "ossec"), rule.get("id"), level,
            str(rule.get("description") or ""), rec.get("srcip") or rec.get("src_ip"),
            str(rec.get("full_log") or ""), ts, [str(g) for g in groups])
        if len(events) >= MAX_EVENTS:
            notes.append(f"event limit {MAX_EVENTS} reached")
            break
    if events:
        return events, notes

    blocks = re.split(r"(?=^\*\* Alert )", content, flags=re.MULTILINE)
    for block in blocks:
        if not block.lstrip().startswith("** Alert "):
            continue
        lines = block.strip().splitlines()
        header = lines[0]
        m = re.search(r"\*\* Alert (\d+)\.\d+:", header)
        ts = _ts_from_epoch(int(m.group(1))) if m else None
        host = "ossec"
        message = lines[1].strip()[:200] if len(lines) > 1 else ""
        hm = re.search(r"\d{2}:\d{2}:\d{2}\s+(\S+?)\s*->", message)
        if hm:
            host = hm.group(1)
        rule_id, level, desc = "", 0, ""
        rm = re.search(r"Rule:\s*(\d+)\s*\(level\s*(\d+)\)\s*->\s*'(.*)'", block)
        if rm:
            rule_id, level, desc = rm.group(1), int(rm.group(2)), rm.group(3)
        src_ip = None
        sm = re.search(r"Src IP:\s*(\S+)", block)
        if sm and IP_RE.fullmatch(sm.group(1)):
            src_ip = sm.group(1)
        full = "\n".join(lines[2:10]).strip()
        add(host, rule_id, level, desc, src_ip, full, ts)
        if len(events) >= MAX_EVENTS:
            notes.append(f"event limit {MAX_EVENTS} reached")
            break
    if not events:
        notes.append("no OSSEC/Wazuh alerts matched; use alerts.log text or JSON alert export")
    return events, notes


# ------------------------------------------------------------------ generic SIEM row mapping
SIGNATURE_KEYS = ("rule.name", "signature", "alert.signature", "suricata.eve.alert.signature",
                  "rule.description", "search_name", "ids.signature", "alert_name")
SEVERITY_KEYS = ("alert.severity", "suricata.eve.alert.severity", "rule.level", "severity", "priority", "urgency")


def _flatten_row(row: dict[str, Any], prefix: str = "", depth: int = 0) -> dict[str, Any]:
    """Flatten nested ECS documents to dotted keys (source.ip, host.name, ...)."""
    out: dict[str, Any] = {}
    for key, value in row.items():
        name = f"{prefix}.{key}" if prefix else str(key)
        if isinstance(value, dict) and depth < 3:
            out.update(_flatten_row(value, name, depth + 1))
        elif isinstance(value, list):
            scalars = [v for v in value if not isinstance(v, (dict, list))]
            if scalars:
                out[name] = scalars[0] if len(scalars) == 1 else scalars
        else:
            out[name] = value
    return out


def _siem_row(row: dict[str, Any], source_tool: str, target: str | None) -> dict[str, Any] | None:
    """Turn one flattened SIEM/ECS row into a NYXARA event. Returns None when empty."""
    if not isinstance(row, dict):
        return None
    flat = {str(k).strip().lower(): v for k, v in _flatten_row(row).items() if not isinstance(v, (dict, list))}
    raw_payload = flat.get("_raw") or flat.get("raw") or flat.get("message")
    if isinstance(raw_payload, str) and raw_payload.strip().startswith("{"):
        parsed = _json_or_none(raw_payload)
        if isinstance(parsed, dict):
            for key, value in parsed.items():
                if not isinstance(value, (dict, list)):
                    flat.setdefault(str(key).strip().lower(), value)
    if not flat:
        return None
    signature = _ci_get(flat, *SIGNATURE_KEYS)
    src = _ci_get(flat, "source.ip", "src_ip", "src", "srcip", "source_ip", "id.orig_h")
    dst = _ci_get(flat, "destination.ip", "dest_ip", "dst", "dst_ip", "dstip", "id.resp_h", "dest")
    host = _ci_get(flat, "host.name", "hostname", "host", "observer.name", "agent.name", "computer")
    user = _ci_get(flat, "user.name", "username", "user", "account")
    sev_raw = _ci_get(flat, *SEVERITY_KEYS)
    priority, score = _soc_severity(sev_raw)
    ts_raw = _ci_get(flat, "@timestamp", "timestamp", "_time", "event_time", "ts", "date")
    ts = _ts_from_epoch(ts_raw) if isinstance(ts_raw, (int, float)) or (isinstance(ts_raw, str) and ts_raw.replace(".", "", 1).isdigit()) else None
    ts = ts or _iso_from_text(str(ts_raw or ""))
    dataset = _ci_get(flat, "event.dataset", "event.module", "sourcetype", "source", "view") or source_tool
    message = str(_ci_get(flat, "_raw", "message", "event.original", "rule.description", "info") or "")[:400]
    common: dict[str, Any] = {
        "hostname": _host_from_target(target, str(host or dst or src or source_tool)),
        "src_ip": src or None, "dst_ip": dst or None,
        "src_port": _int(_ci_get(flat, "source.port", "src_port", "id.orig_p")),
        "dst_port": _int(_ci_get(flat, "destination.port", "dest_port", "dst_port", "id.resp_p")),
        "protocol": _ci_get(flat, "network.transport", "proto", "protocol"),
        "soc": {"tool": source_tool, "dataset": str(dataset)[:80]},
    }
    if user:
        common["user"] = {"name": str(user)[:120]}
    sha = _ci_get(flat, "file.hash.sha256", "sha256", "hash.sha256")
    url = _ci_get(flat, "url.full", "url", "http.url")
    dns = _ci_get(flat, "dns.question.name", "query", "dns")
    if sha:
        common["sha256"] = str(sha)
    if url:
        common["url"] = str(url)
    if dns:
        common["dns"] = str(dns)
    if signature:
        common["ids"] = {"tool": source_tool, "signature": str(signature)[:300],
                         "signature_id": _int(_ci_get(flat, "signature_id", "rule.id", "sid")),
                         "severity": priority}
        return _event("ids_alert", f"artifact:{source_tool}", common, severity=score, ts=ts)
    if src and dst:
        common["summary"] = message
        return _event("network_connection", f"artifact:{source_tool}", common, severity=1, ts=ts)
    common["message"] = message
    return _event("soc_log", f"artifact:{source_tool}", common, severity=score if score > 2 else 2, ts=ts)


def _parse_siem_content(content: str, tool: str, target: str | None) -> tuple[list[dict], list[str]]:
    events: list[dict] = []
    notes: list[str] = []
    rows: list[dict[str, Any]] = []
    data = _json_or_none(content)
    if isinstance(data, dict):
        if isinstance(data.get("hits"), dict) and isinstance(data["hits"].get("hits"), list):
            for h in data["hits"]["hits"]:
                if not isinstance(h, dict):
                    continue
                source_row = h.get("_source")
                rows.append(source_row if isinstance(source_row, dict) else h)
        elif isinstance(data.get("results"), list):
            rows = [r for r in data["results"] if isinstance(r, dict)]
        elif isinstance(data.get("result"), list):
            rows = [r for r in data["result"] if isinstance(r, dict)]
        elif isinstance(data.get("response"), list):
            for item in data["response"]:
                src = item.get("_source") if isinstance(item, dict) else None
                if isinstance(src, dict):
                    rows.append(src)
        elif isinstance(data.get("_source"), dict):
            rows = [data["_source"]]
        else:
            rows = [data]
    elif isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            source_row = item.get("_source")
            rows.append(source_row if isinstance(source_row, dict) else item)
    else:
        rows = _iter_json_lines(content)
        if rows:
            rows = [r.get("_source", r) for r in rows]
    if not rows:
        csv_rows = _csv_rows(content)
        if csv_rows and len(csv_rows[0]) >= 2:
            rows = csv_rows
        elif content.strip():
            # Plain log lines: one event per non-empty line.
            for line in content.splitlines():
                text = line.strip()
                if text:
                    event = _siem_row({"message": text[:400]}, tool, target)
                    if event:
                        events.append(event)
                if len(events) >= MAX_EVENTS:
                    break
            if not events:
                notes.append(f"no {tool} records found; export CSV, JSON, or JSON lines")
            return events, notes
    for row in rows:
        event = _siem_row(row, tool, target)
        if event:
            events.append(event)
        if len(events) >= MAX_EVENTS:
            notes.append(f"event limit {MAX_EVENTS} reached; export a smaller range")
            break
    if not events:
        notes.append(f"no {tool} records found; check the export format")
    return events, notes


def parse_security_onion(content: str, target: str | None = None) -> tuple[list[dict], list[str]]:
    """Parse a Security Onion Hunt CSV export (or JSON) with ECS-style columns."""
    notes = ["Security Onion stores Suricata, Zeek, OSSEC, and Elastic data. This parser reads a Hunt CSV/JSON export; for native logs use the suricata_eve, zeek_conn, or ossec parsers."]
    events, more = _parse_siem_content(content, "security_onion", target)
    return events, notes + more


def parse_splunk(content: str, target: str | None = None) -> tuple[list[dict], list[str]]:
    """Parse a Splunk search export (JSON from the REST API or CSV)."""
    events, notes = _parse_siem_content(content, "splunk", target)
    return events, notes


def parse_elk(content: str, target: str | None = None) -> tuple[list[dict], list[str]]:
    """Parse an Elasticsearch/ELK search response, NDJSON, or CSV export."""
    events, notes = _parse_siem_content(content, "elk", target)
    return events, notes


# ------------------------------------------------------------------ OpenVAS / GVM
OPENVAS_CSV_NAMES = ("name", "nvt", "nvt name", "vulnerability", "title")


def parse_openvas(content: str, target: str | None = None) -> tuple[list[dict], list[str]]:
    """Parse an OpenVAS/GVM XML report or CSV export."""
    events: list[dict] = []
    notes: list[str] = []

    def add(host: str, name: str, oid: str, cvss: float, threat: str, port: str, proto: str,
            description: str, ts: str | None) -> None:
        score = max(1, min(10, int(round(cvss)))) if cvss > 0 else ({"high": 8, "medium": 5, "low": 2}.get(threat.lower(), 2))
        events.append(_event("vuln_finding", "artifact:openvas", {
            "hostname": target or host or "openvas",
            "vuln": {"tool": "openvas", "name": name[:300], "oid": oid, "cvss": cvss,
                     "severity": cvss, "threat": threat, "port": port, "protocol": proto},
            "message": description[:300],
        }, severity=score, ts=ts))

    if "<report" in content or "<results" in content:
        try:
            root = _parse_xml(content)
        except ET.ParseError as exc:
            raise ValueError(f"invalid OpenVAS XML: {exc}")
        scan_ts = None
        for tag in ("scan_start", "creation_time", "start"):
            el = root.find(f".//{tag}")
            if el is not None and el.text:
                scan_ts = _iso_from_text(el.text)
                break
        for result in root.findall(".//result"):
            host_el = result.find("host")
            host = (host_el.text if host_el is not None and host_el.text else "") or ""
            if not host and host_el is not None:
                host = host_el.get("hostname") or host_el.get("ip") or ""
            port_el = result.find("port")
            port_text = (port_el.text if port_el is not None and port_el.text else "") or ""
            port, proto = port_text, ""
            if "/" in port_text:
                port, proto = port_text.split("/", 1)
            nvt = result.find("nvt")
            name = (nvt.findtext("name") if nvt is not None else None) or result.findtext("name") or ""
            if isinstance(name, str):
                name = name.strip()
            oid = nvt.get("oid", "") if nvt is not None else ""
            cvss_text = (nvt.findtext("cvss_base") if nvt is not None else None) or result.findtext("severity") or result.findtext("cvss") or "0"
            try:
                cvss = float(cvss_text)
            except (TypeError, ValueError):
                cvss = 0.0
            threat = (result.findtext("threat") or "").strip()
            desc = result.findtext("description") or ""
            add(host, name, oid, cvss, threat, port, proto, desc, scan_ts)
            if len(events) >= MAX_EVENTS:
                notes.append(f"event limit {MAX_EVENTS} reached")
                break
        if not events:
            notes.append("no OpenVAS results found in the XML report")
        return events, notes

    rows = _csv_rows(content)
    if rows:
        for row in rows:
            host = str(_ci_get(row, "host", "ip", "hostname") or "")
            name = str(_ci_get(row, *OPENVAS_CSV_NAMES) or "")
            if not name and not host:
                continue
            cvss_raw = _ci_get(row, "cvss", "cvss_base", "severity")
            try:
                cvss = float(cvss_raw) if cvss_raw not in (None, "") else 0.0
            except (TypeError, ValueError):
                cvss = 0.0
            add(host, name, str(_ci_get(row, "oid", "nvt oid") or ""), cvss,
                str(_ci_get(row, "threat") or ""), str(_ci_get(row, "port") or ""),
                str(_ci_get(row, "protocol") or ""), str(_ci_get(row, "description", "summary") or ""), None)
            if len(events) >= MAX_EVENTS:
                notes.append(f"event limit {MAX_EVENTS} reached")
                break
        if not events:
            notes.append("CSV needs columns such as host, name, cvss, port, threat")
        return events, notes
    notes.append("input is neither OpenVAS XML nor CSV")
    return events, notes


# ------------------------------------------------------------------ YARA
YARA_LINE_RE = re.compile(r"^(\S+)(?:\s+\[([^\]]*)\])?\s+(\S.*)$")


def parse_yara(content: str, target: str | None = None) -> tuple[list[dict], list[str]]:
    """Parse YARA scan output (default `Rule file` or `-s` format)."""
    events: list[dict] = []
    notes: list[str] = []
    for line in content.splitlines():
        text = line.strip()
        if not text or text.startswith(("0x", "error", "warning")):
            continue
        m = YARA_LINE_RE.match(text)
        if not m:
            continue
        rule_name, tags, rest = m.groups()
        path = rest.strip()
        if path.startswith("$1:") or path.startswith("0x"):
            continue
        events.append(_event("av_detection", "artifact:yara", {
            "hostname": target or "yara-scan",
            "file": {"path": path[:400], "name": path.rsplit("/", 1)[-1][:200]},
            "av": {"tool": "yara", "rule": rule_name[:200],
                   "tags": [t.strip() for t in (tags or "").split(",") if t.strip()]},
            "message": f"YARA rule {rule_name} matched {path.rsplit('/', 1)[-1][:160]}",
        }, severity=7))
        if len(events) >= MAX_EVENTS:
            notes.append(f"event limit {MAX_EVENTS} reached")
            break
    if not events:
        notes.append("no YARA matches found; use default output (`yara rules.yar target`) or -s")
    notes.append("A YARA match is a heuristic signal from your rule, not proof of malware.")
    return events, notes


# ------------------------------------------------------------------ ClamAV
CLAM_RE = re.compile(r"^(.*?):\s+(.+?)\s+(FOUND|INFECTED)\s*$")


def parse_clamav(content: str, target: str | None = None) -> tuple[list[dict], list[str]]:
    """Parse clamscan/clamd output for infected files."""
    events: list[dict] = []
    notes: list[str] = []
    for line in content.splitlines():
        text = line.strip()
        if not text:
            continue
        m = CLAM_RE.match(text)
        if not m:
            continue
        path, signature, _kind = m.groups()
        events.append(_event("av_detection", "artifact:clamav", {
            "hostname": target or "clamav-scan",
            "file": {"path": path.strip()[:400], "name": path.strip().rsplit("/", 1)[-1][:200]},
            "av": {"tool": "clamav", "signature": signature.strip()[:200]},
            "message": f"ClamAV signature {signature.strip()[:160]} matched {path.strip().rsplit('/', 1)[-1][:160]}",
        }, severity=8))
        if len(events) >= MAX_EVENTS:
            notes.append(f"event limit {MAX_EVENTS} reached")
            break
    if not events:
        notes.append("no infected files found; clamscan prints `<path>: <signature> FOUND` per hit")
    return events, notes


# ------------------------------------------------------------------ Any.run sandbox
SANDBOX_VERDICT_WORDS = ("malicious", "suspicious", "no_threats", "no threats", "benign", "clean", "unknown")


def _normalize_verdict(value: Any) -> str:
    text = str(value or "").strip().lower().replace("-", "_").replace(" ", "_")
    if text in ("malicious", "suspicious", "no_threats", "benign", "clean"):
        return text
    if "malicious" in text:
        return "malicious"
    if "suspicious" in text:
        return "suspicious"
    if "no_threat" in text or "clean" in text or "benign" in text:
        return "no_threats"
    return text or "unknown"


def _sandbox_score(verdict: str) -> int:
    return {"malicious": 8, "suspicious": 6}.get(verdict, 2)


def parse_anyrun(content: str, target: str | None = None) -> tuple[list[dict], list[str]]:
    """Parse an Any.run sandbox report (JSON) or text summary."""
    events: list[dict] = []
    notes: list[str] = []
    data = _json_or_none(content)
    if isinstance(data, dict):
        analysis = data["analysis"] if isinstance(data.get("analysis"), dict) else {}
        verdict = _normalize_verdict(analysis.get("verdict") or data.get("verdict"))
        score = analysis["scores"] if isinstance(analysis.get("scores"), dict) else {}
        signatures = []
        for sig in data.get("signatures") or []:
            if isinstance(sig, dict):
                signatures.append({"name": str(sig.get("name") or sig.get("title") or "")[:200],
                                   "severity": str(sig.get("severity") or "")[:40],
                                   "description": str(sig.get("description") or "")[:300]})
        network = data["network"] if isinstance(data.get("network"), dict) else {}
        urls = []
        for entry in network.get("http") or network.get("httpRequests") or []:
            if isinstance(entry, dict):
                req = entry["request"] if isinstance(entry.get("request"), dict) else entry
                url = req.get("url") or entry.get("url")
                if url:
                    urls.append(str(url)[:400])
        processes = data["processes"] if isinstance(data.get("processes"), list) else []
        sample = data["sample"] if isinstance(data.get("sample"), dict) else {}
        sample_name = target or str(sample.get("name") or data.get("filename") or "sample")
        events.append(_event("sandbox_report", "artifact:anyrun", {
            "hostname": target or "anyrun-sandbox",
            "file": {"name": sample_name[:200], "hash": {"sha256": sample.get("sha256") or data.get("sha256")}},
            "sandbox": {"tool": "anyrun", "verdict": verdict, "scores": score,
                        "signatures": [s["name"] for s in signatures][:30],
                        "processes": len(processes), "http_requests": len(urls)},
            "urls": sorted(set(urls))[:50],
        }, severity=_sandbox_score(verdict)))
        if not signatures:
            notes.append("no signatures in the Any.run report")
        if verdict in ("unknown", ""):
            notes.append("verdict was not present; check the report shape")
        return events, notes

    verdict = "unknown"
    for word in SANDBOX_VERDICT_WORDS:
        for variant in {word, word.replace(" ", "_"), word.replace("_", " ")}:
            if re.search(r"(?i)verdict[:\s=]+[^\w]*" + re.escape(variant), content):
                verdict = _normalize_verdict(word)
                break
        if verdict != "unknown":
            break
    if verdict == "unknown":
        lowered = content.lower()
        if "malicious" in lowered:
            verdict = "malicious"
        elif "suspicious" in lowered:
            verdict = "suspicious"
    sigs = re.findall(r"(?im)^\s*signature[:\s]+(.+)$", content)
    urls = re.findall(r"https?://[^\s\"'<>]+", content)[:50]
    events.append(_event("sandbox_report", "artifact:anyrun", {
        "hostname": target or "anyrun-sandbox",
        "sandbox": {"tool": "anyrun", "verdict": verdict, "signatures": [s.strip()[:200] for s in sigs][:30]},
        "urls": sorted(set(urls))[:50],
    }, severity=_sandbox_score(verdict)))
    notes.append("text summary parsed; a JSON report gives more fields")
    return events, notes


# ------------------------------------------------------------------ Cuckoo Sandbox
def parse_cuckoo(content: str, target: str | None = None) -> tuple[list[dict], list[str]]:
    """Parse a Cuckoo Sandbox JSON report (or a short text summary)."""
    events: list[dict] = []
    notes: list[str] = []
    data = _json_or_none(content)
    if isinstance(data, dict):
        info = data["info"] if isinstance(data.get("info"), dict) else {}
        target_info = data["target"] if isinstance(data.get("target"), dict) else {}
        file_info = target_info["file"] if isinstance(target_info.get("file"), dict) else {}
        try:
            score = float(info.get("score") or data.get("score") or 0)
        except (TypeError, ValueError):
            score = 0.0
        verdict = "malicious" if score >= 7 else "suspicious" if score >= 4 else "no_threats"
        signatures = []
        for sig in data.get("signatures") or []:
            if isinstance(sig, dict):
                signatures.append({"name": str(sig.get("name") or "")[:200],
                                   "severity": str(sig.get("severity") or "")[:40],
                                   "description": str(sig.get("description") or "")[:300]})
        behavior = data["behavior"] if isinstance(data.get("behavior"), dict) else {}
        network = data["network"] if isinstance(data.get("network"), dict) else {}
        hosts = [str(h) for h in network.get("hosts") or []][:50]
        urls = []
        for entry in network.get("http") or []:
            if isinstance(entry, dict):
                url = entry.get("uri") or entry.get("url")
                if url:
                    host = entry.get("host") or ""
                    urls.append(f"{host}{url}" if host and str(url).startswith("/") else str(url))
        dropped = data["dropped"] if isinstance(data.get("dropped"), list) else []
        events.append(_event("sandbox_report", "artifact:cuckoo", {
            "hostname": target or "cuckoo-sandbox",
            "file": {"name": str(target or file_info.get("name") or "sample")[:200],
                     "hash": {"sha256": file_info.get("sha256")}},
            "sandbox": {"tool": "cuckoo", "verdict": verdict, "score": score,
                        "signatures": [s["name"] for s in signatures][:30],
                        "processes": len(behavior.get("processes") or []),
                        "dropped": len(dropped), "hosts": hosts, "http_requests": len(urls)},
            "urls": sorted(set(urls))[:50],
        }, severity=_sandbox_score(verdict)))
        if score == 0:
            notes.append("score missing or zero; check that this is the full Cuckoo report.json")
        return events, notes

    verdict = "malicious" if "malicious" in content.lower() else "suspicious" if "suspicious" in content.lower() else "no_threats"
    events.append(_event("sandbox_report", "artifact:cuckoo", {
        "hostname": target or "cuckoo-sandbox",
        "sandbox": {"tool": "cuckoo", "verdict": verdict},
    }, severity=_sandbox_score(verdict)))
    notes.append("text summary parsed; the JSON report gives more fields")
    return events, notes


# ------------------------------------------------------------------ MISP
MISP_TYPE_MAP = {
    "ip-src": "ip", "ip-dst": "ip", "ip": "ip", "ip-dst|port": "ip", "ip-src|port": "ip",
    "domain": "domain", "hostname": "domain", "domain|ip": "domain",
    "url": "url", "uri": "url", "link": "url",
    "md5": "md5", "sha1": "hash", "sha256": "sha256", "filename": "filename",
    "email-src": "email", "email-dst": "email", "email": "email", "target-email": "email",
}


def parse_misp_attributes(content: str) -> list[dict[str, Any]]:
    """Extract indicator rows from a MISP JSON export. Shared with intel import."""
    data = _json_or_none(content)
    if isinstance(data, list) and data and isinstance(data[0], dict) and "Event" not in data[0] and "Attribute" not in data[0]:
        # A search result without an Event wrapper.
        if "type" in data[0] and "value" in data[0]:
            data = {"Event": {"Attribute": data}}
    events: list[dict[str, Any]] = []
    if isinstance(data, dict) and isinstance(data.get("response"), list):
        events = [item["Event"] for item in data["response"] if isinstance(item, dict) and isinstance(item.get("Event"), dict)]
    elif isinstance(data, dict):
        events = data["Event"] if isinstance(data.get("Event"), list) else [data.get("Event", data)]
    elif isinstance(data, list):
        events = [item.get("Event", item) for item in data if isinstance(item, dict)]
    rows: list[dict[str, Any]] = []
    for event in events:
        if not isinstance(event, dict):
            continue
        event_info = str(event.get("info") or "")[:200]
        attrs = list(event.get("Attribute") or [])
        for obj in event.get("Object") or []:
            if isinstance(obj, dict):
                attrs.extend(obj.get("Attribute") or [])
        for attr in attrs:
            if not isinstance(attr, dict):
                continue
            misp_type = str(attr.get("type") or "").strip().lower()
            ioc_type = MISP_TYPE_MAP.get(misp_type)
            value = str(attr.get("value") or "").strip()
            if not ioc_type or not value or len(value) > 512:
                continue
            if ioc_type == "ip" and "|" in value:
                value = value.split("|", 1)[0]
            if misp_type.startswith("sha1"):
                ioc_type = "sha256" if len(value) == 64 else "md5" if len(value) == 32 else "hash"
            try:
                confidence = 0.85 if str(attr.get("to_ids", "")).lower() in ("true", "1") else 0.6
                if attr.get("confidence") not in (None, ""):
                    confidence = max(0.0, min(1.0, float(attr["confidence"]) / 100.0 if float(attr["confidence"]) > 1 else float(attr["confidence"])))
            except (TypeError, ValueError):
                confidence = 0.6
            rows.append({"ioc_type": ioc_type, "value": value, "confidence": confidence,
                         "source": "misp", "event_info": event_info,
                         "tags": [str(t.get("name") if isinstance(t, dict) else t) for t in (attr.get("Tag") or [])]})
    return rows


def parse_misp(content: str, target: str | None = None) -> tuple[list[dict], list[str]]:
    """Parse a MISP JSON export into intel_indicator events."""
    rows = parse_misp_attributes(content)
    events = []
    for row in rows:
        events.append(_event("intel_indicator", "artifact:misp", {
            "hostname": target or "misp",
            "ioc": {"type": row["ioc_type"], "value": row["value"],
                    "source": "misp", "event_info": row["event_info"], "tags": row.get("tags", [])},
            "message": f"MISP indicator {row['ioc_type']} {row['value'][:100]}",
        }, severity=2))
        if len(events) >= MAX_EVENTS:
            break
    notes = []
    if not events:
        notes.append("no MISP attributes mapped; supported types: ip, domain, url, md5, sha1, sha256, email, filename")
    else:
        notes.append("To match these indicators against live events, import the same file with format=misp on /api/indicators/import")
    return events, notes


# ------------------------------------------------------------------ Velociraptor
VELO_TIME_KEYS = ("Timestamp", "_ts", "EventTime", "StartTime", "Time", "timestamp")


def parse_velociraptor(content: str, target: str | None = None) -> tuple[list[dict], list[str]]:
    """Parse Velociraptor VQL/flow result JSON (rows) into endpoint artifacts."""
    events: list[dict] = []
    notes: list[str] = []
    rows: list[dict[str, Any]] = []
    source = "velociraptor"
    data = _json_or_none(content)
    if isinstance(data, dict):
        if isinstance(data.get("Rows"), list):
            rows = [r for r in data["Rows"] if isinstance(r, dict)]
            source = str(data.get("Source") or data.get("Artifact") or source)
        elif isinstance(data.get("results"), list):
            rows = [r for r in data["results"] if isinstance(r, dict)]
        elif isinstance(data.get("rows"), list):
            rows = [r for r in data["rows"] if isinstance(r, dict)]
        else:
            rows = [data]
    elif isinstance(data, list):
        rows = [r for r in data if isinstance(r, dict)]
    else:
        rows = _iter_json_lines(content)
    for row in rows:
        host = _ci_get(row, "Hostname", "host.name", "ClientName", "Computer", "hostname") or target or "velociraptor"
        user = _ci_get(row, "User", "Username", "user.name", "Owner")
        proc = _ci_get(row, "ProcessName", "Name", "process.name", "Image")
        cmd = _ci_get(row, "CommandLine", "CmdLine", "ProcessCommandLine", "command")
        path = _ci_get(row, "FullPath", "Path", "FileName", "file.path")
        sha = _ci_get(row, "SHA256", "sha256", "Hash", "file.hash.sha256")
        ts_raw = _ci_get(row, *VELO_TIME_KEYS)
        ts = _ts_from_epoch(ts_raw) if not isinstance(ts_raw, str) or ts_raw.replace(".", "", 1).isdigit() else _iso_from_text(str(ts_raw))
        sev_raw = _ci_get(row, "Severity", "severity", "Level", "level")
        score = _soc_severity(sev_raw)[1] if sev_raw not in (None, "") else 2
        data_out: dict[str, Any] = {
            "hostname": str(target or host),
            "endpoint": {"tool": "velociraptor", "source": source[:120],
                         "columns": sorted(str(k) for k in row.keys())[:30]},
        }
        if user:
            data_out["user"] = str(user)[:120]
        if proc:
            data_out["process"] = str(proc)[:200]
        if cmd:
            data_out["command"] = str(cmd)[:400]
        if path:
            data_out["path"] = str(path)[:400]
        if sha:
            data_out["sha256"] = str(sha)
        summary = _ci_get(row, "Message", "message", "Description", "Summary", "Details")
        if summary:
            data_out["message"] = str(summary)[:400]
        events.append(_event("endpoint_artifact", "artifact:velociraptor", data_out,
                             severity=max(1, min(10, int(score))), ts=ts))
        if len(events) >= MAX_EVENTS:
            notes.append(f"event limit {MAX_EVENTS} reached")
            break
    if not events:
        notes.append("no Velociraptor rows found; export VQL/flow results as JSON (Rows array or JSON lines)")
    return events, notes


# ------------------------------------------------------------------ Autopsy
AUTOPSY_DATE_KEYS = ("date", "datetime", "timestamp", "time", "date/time", "date_time")
AUTOPSY_DESC_KEYS = ("description", "message", "event", "details", "value", "url", "path", "name")


def parse_autopsy(content: str, target: str | None = None) -> tuple[list[dict], list[str]]:
    """Parse an Autopsy forensic export (timeline CSV, artifact CSV, or text)."""
    events: list[dict] = []
    notes: list[str] = []
    rows = _csv_rows(content)
    if rows:
        for row in rows:
            date = _ci_get(row, *AUTOPSY_DATE_KEYS)
            desc = _ci_get(row, *AUTOPSY_DESC_KEYS)
            if not date and not desc:
                continue
            host = _ci_get(row, "host", "hostname", "computer", "source machine") or target or "autopsy-case"
            user = _ci_get(row, "user", "username", "owner", "account")
            path = _ci_get(row, "path", "file", "full path", "url")
            artifact_type = _ci_get(row, "type", "artifact", "artifact type", "category", "sourcetype") or "timeline"
            data_out: dict[str, Any] = {
                "hostname": str(host)[:200],
                "forensic": {"tool": "autopsy", "artifact_type": str(artifact_type)[:80]},
                "message": str(desc or "")[:400],
            }
            if user:
                data_out["user"] = str(user)[:120]
            if path:
                data_out["path"] = str(path)[:400]
            ts_text = str(date or "")
            iso = _iso_from_text(ts_text) or _iso_from_text(ts_text.replace(" ", "T"))
            events.append(_event("forensic_artifact", "artifact:autopsy", data_out, severity=2, ts=iso))
            if len(events) >= MAX_EVENTS:
                notes.append(f"event limit {MAX_EVENTS} reached")
                break
        if not events:
            notes.append("CSV needs a date/time column and a description column (Autopsy timeline export)")
        return events, notes
    for line in content.splitlines():
        text = line.strip()
        if not text:
            continue
        events.append(_event("forensic_artifact", "artifact:autopsy", {
            "hostname": target or "autopsy-case",
            "forensic": {"tool": "autopsy", "artifact_type": "report"},
            "message": text[:400],
        }, severity=2))
        if len(events) >= MAX_EVENTS:
            notes.append(f"event limit {MAX_EVENTS} reached")
            break
    if not events:
        notes.append("no Autopsy rows found; export a timeline or artifact CSV")
    else:
        notes.append("non-CSV text imported line by line; timestamps are unknown")
    return events, notes


def _review_parser(key):
    from .review_formats import extract

    def parse(content, target=None):
        return extract(key, json.loads(content), target, MAX_EVENTS)
    return parse


PARSERS: dict[str, tuple[str, Callable[[str, str | None], tuple[list[dict], list[str]]]]] = {
    **{key: (desc, _review_parser(key)) for key, desc in FORMATS.items()},
    "nmap_xml": ("nmap -oX XML output", parse_nmap_xml),
    "nmap_text": ("nmap normal text output", parse_nmap_text),
    "tcpdump": ("tcpdump -nn text output", parse_tcpdump),
    "wireshark": ("Wireshark/tshark packet list text or field CSV", parse_wireshark),
    "zeek_conn": ("Zeek (Bro) conn.log", parse_zeek_conn),
    "suricata_eve": ("Suricata eve.json", parse_suricata_eve),
    "snort": ("Snort fast alert log or alert_json", parse_snort),
    "ossec": ("OSSEC/Wazuh alerts.log or JSON alerts", parse_ossec),
    "security_onion": ("Security Onion Hunt CSV/JSON export", parse_security_onion),
    "splunk": ("Splunk search export (JSON or CSV)", parse_splunk),
    "elk": ("Elasticsearch/ELK search response (JSON, NDJSON, CSV)", parse_elk),
    "openvas": ("OpenVAS/GVM XML report or CSV", parse_openvas),
    "yara": ("YARA scan output (default or -s)", parse_yara),
    "clamav": ("ClamAV clamscan/clamd output", parse_clamav),
    "misp": ("MISP JSON export (events with attributes)", parse_misp),
    "anyrun": ("Any.run sandbox report (JSON or text summary)", parse_anyrun),
    "cuckoo": ("Cuckoo Sandbox JSON report", parse_cuckoo),
    "velociraptor": ("Velociraptor VQL/flow result JSON", parse_velociraptor),
    "autopsy": ("Autopsy timeline or artifact CSV export", parse_autopsy),
    "ghidra": ("Ghidra function/import/string export", parse_ghidra),
    "msf_log": ("Metasploit console log (authorised tests)", parse_msf_log),
}


def parse_artifact(tool: str, content: str, target: str | None = None) -> tuple[list[dict], list[str]]:
    if tool not in PARSERS:
        raise ValueError(f"unknown tool '{tool}'; supported: {', '.join(sorted(PARSERS))}")
    if not isinstance(content, str):
        raise ValueError("artifact content must be text")
    if len(content) > MAX_TEXT:
        raise ValueError("artifact exceeds the 2 MB import limit; split it or use the API in batches")
    if not content.strip():
        raise ValueError("artifact is empty")
    _, parser = PARSERS[tool]
    try:
        if len(content.encode("utf-8")) > MAX_TEXT:
            raise ValueError("artifact exceeds the 2 MB import limit")
        events, notes = parser(content, target)
        result = events[:MAX_EVENTS], notes
        json.dumps(result, ensure_ascii=False, allow_nan=False).encode("utf-8")
        return result
    except (RecursionError, OverflowError, AttributeError, LookupError, TypeError, OSError, csv.Error, ET.ParseError) as exc:
        raise ValueError("invalid artifact structure") from exc


def describe_tools() -> list[dict[str, Any]]:
    return [{"tool": key, "description": desc, "parses": True, "executes": False}
            for key, (desc, _fn) in PARSERS.items()]
