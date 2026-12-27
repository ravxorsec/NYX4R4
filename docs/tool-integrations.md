# Tool integrations and artifact analysis

RAVXOR NYXARA does not run security tools. It **parses output you already have**
in 31 formats and turns it into events. The normal pipeline then applies
normalisation, asset and identity enrichment, detection rules, risk scoring,
threat-intel matching, and the alert queue.

Import saved reports from authorised systems. The importer never launches the tools.

Open **Artifact import** in the console and paste text or load a file (up to
2 MB). The default **auto** mode detects the tool format from the content; you
can also choose a specific parser. Optionally set a **target** label (asset host
name). The response lists `tool`, `detected_tool`, `confidence`, `parsed`,
`ingested`, `alert_ids`, `notes`, and `executes_tools: false`.

## Choose an import method

| Method | How to submit an export | Tenant selection |
|---|---|---|
| Console or API | Send `{"content":"…"}` to `POST /api/artifacts/import`. Add `tool` or `target` if needed. | Use a session with `investigate` or an API key with ingest access. |
| MCP | Call `nyx4r4_import_artifact` with a write-scoped key. | The key determines the tenant. |
| CLI | Run `PYTHONPATH=backend python -m nyx4r4 import-artifact --file scan.xml` in the configured service environment. | Add `--tenant <id>` on shared servers. The tenant must be active. |
| Drop folder | Finish writing a file with a `.part` suffix in the import folder, then rename it to its final name. | The database must contain exactly one tenant and that tenant must be active. |

Use UTF-8 text up to 2,000,000 bytes. A leading UTF-8 BOM is accepted on local file imports. Split larger exports into complete documents. Each import returns at most 500 events. Compare the imported count with the source and read `notes` for parser-specific skips. Automatic detection can miss a format. On HTTP 422, check the content and try an explicit parser.

Console, HTTP and MCP imports share the tenant’s UTC-minute event budget with `/api/ingest`. If the parsed batch exceeds the available budget, no events from that batch are written. Wait for the next minute, or split a report that exceeds the entire budget. HTTP clients get 429 and a retry interval. MCP clients get a tool error. Local CLI and folder imports share the queue but do not use the API budget.

### Check the drop folder

Use a single scheduler process. The default folder is `/var/lib/nyx4r4/import`. With scheduling enabled, maintenance normally runs every 300 seconds. An administrator can also run `POST /api/maintenance/run`. Read `artifacts_imported`, `artifacts_failed` and any `artifacts_error` in its summary.

- Use ordinary files and writable service-owned directories on one filesystem. Avoid links. A busy queue leaves the file pending for the next pass.
- Check `done/` for the original bytes and a `.result.json` receipt. Names over 180 filesystem bytes use a digest and the receipt records the original name. Look for `artifact.drop.import` in the audit log.
- Check `failed/` for rejected files and `.error.txt` diagnostics. Review `artifact.drop.failed` before resubmitting. A crash or disk error can interrupt processing between event writes and archival. Reconcile the event store first.

## Saved scanner reports

Choose **Auto** with one UTF-8 JSON document. Keep names and paths in the protected source report. The ten readers emit `scanner_finding` with an identifier, ordinal, normalized rating and optional host. High, critical and error ratings produce review alerts. The importer never resolves referenced URLs. The drop folder archives the original input, including any secrets, so redact before export and protect both archive directories.

| Key | Accepted evidence |
|---|---|
| sarif | SARIF 2.1.0 runs with rule IDs and fail, review or open results without an accepted suppression |
| bandit | Issues with test IDs and severity |
| semgrep | Results with check IDs, path and extra severity. Only JSON true marks an ignored finding |
| trivy | JSON report with artifact name and vulnerability results |
| grype | Source, descriptor and vulnerability matches |
| checkov | One check type with failed checks |
| pip_audit | Dependency list with vulnerability IDs and fixes array |
| gitleaks | Array of findings with rule ID, file and fingerprint |
| npm_audit | Version 2 vulnerability map by package |
| dependency_check | Project information, report schema and dependency vulnerabilities |

Split files above 2,000,000 bytes or 500 findings. Empty reports and unsupported shapes may fail detection. See [sample shapes](../tests/test_expansion.py). An unrated result is evidence for review, never a clean bill of health.

## Automatic format detection

`detect_tool(content)` in `backend/nyx4r4/autoimport.py` scores independent
format signatures (XML root tags, JSON keys, JSON-line event types, CSV header
columns, line patterns such as Snort `[**]`, OSSEC `** Alert`, YARA matches,
ClamAV `FOUND`, and so on). It returns the best parser key and a confidence
between 0 and 1. It is deterministic: the same input always picks the same
parser. When nothing matches, the import is refused with a clear message; it
does not guess. A wrong auto-detection can always be corrected by sending the
explicit parser key.

Default detection is covered by tests for every supported tool format
(`tests/test_tool_parsers.py::test_auto_detect_formats`).

## 1. Parser catalog

| Parser key | Tool | Accepted input | Event type(s) | Rules |
|---|---|---|---|---|
| `nmap_xml` | Nmap | `nmap -oX scan.xml` | `asset_service` per open port | `nyx-1019` |
| `nmap_text` | Nmap | `nmap` text output with `open` lines | `asset_service` | `nyx-1019` |
| `wireshark` | Wireshark / tshark | `tshark -r f.pcap -t ad` text or `tshark -T fields -E header=y -E separator=, ...` CSV | `network_connection` | intel, UEBA |
| `tcpdump` | tcpdump | `tcpdump -nn -r f.pcap` text | `network_connection` | intel, UEBA |
| `zeek_conn` | Zeek (Bro) | `conn.log` with `#fields` header | `network_connection` | intel, UEBA and `nyx-1256` |
| `suricata_eve` | Suricata | `eve.json` lines with `event_type: alert` | `ids_alert` | `nyx-1020` |
| `snort` | Snort | fast alert text or `alert_json` lines | `ids_alert` | `nyx-1020` |
| `ossec` | host IDS | `alerts.log` blocks or JSON alert lines | `hids_alert` | `nyx-1026` |
| `security_onion` | Security Onion | Hunt CSV/JSON export with ECS columns | `ids_alert`, `network_connection`, `soc_log` | `nyx-1020` |
| `splunk` | search platform | search export JSON (`results`) or CSV | `ids_alert`, `network_connection`, `soc_log` | `nyx-1020` |
| `elk` | ELK / Elasticsearch | search response JSON (`hits.hits`), NDJSON, or CSV | `ids_alert`, `network_connection`, `soc_log` | `nyx-1020` |
| `openvas` | OpenVAS / GVM | XML report or CSV | `vuln_finding` | `nyx-1025` |
| `yara` | YARA | match output (default or `-s`) | `av_detection` | `nyx-1024` |
| `clamav` | ClamAV | `clamscan` output with `FOUND` lines | `av_detection` | `nyx-1024` |
| `misp` | MISP | JSON export (`Event.Attribute`) | `intel_indicator` | intel import |
| `anyrun` | Any.run | report JSON or text summary | `sandbox_report` | `nyx-1023` |
| `cuckoo` | Cuckoo Sandbox | `report.json` | `sandbox_report` | `nyx-1023` |
| `velociraptor` | Velociraptor | VQL/flow result JSON (`Rows` or JSON lines) | `endpoint_artifact` | intel, UEBA |
| `autopsy` | Autopsy | timeline/artifact CSV or text report | `forensic_artifact` | — |
| `ghidra` | Ghidra | text export of imports, functions, strings | `ghidra_indicator`, `ghidra_artifact` | `nyx-1021` |
| `msf_log` | Metasploit | console or log text (authorised tests) | `exploit_attempt` | `nyx-1022` |

## 2. How each tool is analysed

### Network discovery and packets

**Nmap** (`nmap_xml`, `nmap_text`)
- Capture: `nmap -sV -oX scan.xml <target>` or `nmap -sV <target>`.
- Extract: host name/IP, open port, protocol, service, product and version.
- Value: builds an inventory event per open service. Rule `nyx-1019` raises a
  medium alert when a remote-access or file-sharing port is open (23, 445,
  3389, 5900, 5985, 5986). The asset is created or updated by enrichment.
- Limits: only `open` ports. XML gives full detail; text mode reads `open` lines.
  UDP open|filtered is not imported.

**Wireshark / tshark** (`wireshark`)
- Capture: `tshark -r capture.pcap -t ad` (packet list) or
  `tshark -r capture.pcap -T fields -E header=y -E separator=, -e frame.time -e ip.src -e ip.dst -e tcp.srcport -e tcp.dstport -e udp.srcport -e udp.dstport -e _ws.col.Protocol -e _ws.col.Info`.
- Extract: source/destination IP and port, protocol, time, info summary.
- Value: same shape as tcpdump, so intel matching (source/destination IP),
  UEBA (new source IP, multi-host fan-out, event-rate spike), and hunting work.
- Limits: text list or field CSV, not `.pcap` binary. Encrypted payloads stay
  unreadable. No protocol dissection beyond the exported fields.

**tcpdump** (`tcpdump`)
- Capture: `tcpdump -nn -r capture.pcap > out.txt` (text). Not pcap binary.
- Extract: time, source/destination IP and port, TCP flags, summary.
- Value: connection events for intel matching and UEBA. Rule `nyx-1009`
  (shadow AI) also matches DNS/connection destinations.
- Limits: text format only.

**Zeek / Bro** (`zeek_conn`)
- Capture: the `conn.log` file (TSV with `#fields` header) or a JSON export
  that uses the same field names.
- Extract: `ts, id.orig_h, id.orig_p, id.resp_h, id.resp_p, proto, service,
  orig_bytes, resp_bytes, conn_state`.
- Value: connection records with byte counts, for intel matching, UEBA, and
  hunting. `bytes_in`/`bytes_out` support exfiltration review.
- Limits: `conn.log` only in this build. `dns.log`, `http.log`, `ssl.log`, and
  other Zeek logs are not parsed yet.

### Detection and endpoint sensors

**Suricata** (`suricata_eve`)
- Capture: `eve.json` (JSON lines).
- Extract: alerts only (`event_type: alert`): timestamp, 5-tuple, signature,
  signature ID, category, severity. Severity 1 → event severity 8; `nyx-1020`
  fires on severity 1.
- Value: IDS alert events joined to the same asset graph.
- Limits: non-alert records (flow, dns, http) are skipped.

**Snort** (`snort`)
- Capture: fast alert log text (default `alert_fast`) or `alert_json` lines.
- Extract: gid/sid/rev, message, classification, priority (1–4), time, 5-tuple.
  Priority maps to severity (1→8, 2→6, 3→4). `ids.severity` keeps the priority
  so `nyx-1020` fires on priority 1, same as Suricata severity 1.
- Value: IDS alerts even when you use Snort instead of Suricata.
- Limits: fast and JSON formats only. `unified2` binary needs conversion.

**host IDS** (`ossec`)
- Capture: `alerts.log` text blocks or JSON alert lines (`alerts.json`).
- Extract: rule ID, rule level (0–16), description, agent/host name, source IP,
  full log excerpt, groups.
- Value: `hids_alert` events. Rule `nyx-1026` fires at level 10 or higher.
  Host-level rules (SSH brute force, file integrity, rootkit) now appear beside
  network detections.
- Limits: OSSEC decoder internals are not re-run; NYXARA reads the alert text.

**Security Onion** (`security_onion`)
- Capture: a **Hunt** export (CSV or JSON) from the Security Onion console, or
  the raw Suricata/Zeek/OSSEC files through their own parsers above.
- Extract: ECS-style columns mapped flexibly: timestamp, source/destination IP
  and port, host, rule name/signature, severity, dataset, message.
- Value: rows with a signature become `ids_alert` (and can fire `nyx-1020`),
  rows with IP pairs become `network_connection`, other rows become `soc_log`.
- Limits: Security Onion is a platform of platforms. This parser reads export
  rows, not the live Elasticsearch cluster. For native logs use
  `suricata_eve`, `zeek_conn`, or `ossec`.

**Velociraptor** (`velociraptor`)
- Capture: VQL/flow result export as JSON with a `Rows` array, a JSON array of
  rows, or JSON lines.
- Extract: host, user, process name, command line, path, SHA-256, timestamp,
  severity, message; the column names and artifact source are kept in
  `endpoint.endpoint`.
- Value: endpoint artifacts (prefetch, autoruns, process listings) become
  `endpoint_artifact` events that share the asset and identity graph. Hashes and
  IPs can match indicators.
- Limits: Velociraptor server API, live queries, and hunts are not called.
  Column names vary by artifact; known aliases are mapped and the rest stay in
  `endpoint.columns`.

### SIEM and data platforms

**search platform** (`splunk`)
- Capture: `splunk search "..." -output json` (the `results` array) or the CSV
  export from the search platform UI.
- Extract: `_time`, `host`, `sourcetype`, `source`, `_raw`, plus fields such as
  `signature`, `severity`, `src`, `dest`. If `_raw` is JSON, its scalar fields
  are read too.
- Value: rows with a signature/rule field become `ids_alert`; IP pairs become
  `network_connection`; other rows become `soc_log`. Every event carries
  `soc.tool = splunk` and `soc.dataset = sourcetype`.
- Limits: export only. No search platform API connection, no saved-search scheduling.

**ELK / Elasticsearch** (`elk`)
- Capture: an Elasticsearch search response (`hits.hits[]._source`), NDJSON
  documents, or an Elasticsearch CSV export.
- Extract: nested ECS documents are flattened: `@timestamp`, `source.ip`,
  `destination.ip`, `source.port`, `destination.port`, `host.name`, `user.name`,
  `rule.name`, `rule.level`, `event.dataset`, `file.hash.sha256`, `url.full`,
  `dns.question.name`, `message`. `event.kind: alert` or a rule name gives
  `ids_alert`.
- Value: ECS field names line up with NYXARA's normaliser, so enrichment, intel
  matching, and rules apply directly.
- Limits: export only. No cluster connection. Very large responses are cut at
  500 events.

### Vulnerability, malware, and file analysis

**OpenVAS / GVM** (`openvas`)
- Capture: the GVM XML report (`<report>`) or the CSV report export.
- Extract: host, port/protocol, NVT name and OID, CVSS base score, threat,
  description, scan time.
- Value: `vuln_finding` events per result, severity from CVSS. Rule `nyx-1025`
  fires at CVSS 9.0 or higher. Findings join the asset graph so a critical
  finding and an active alert on the same host combine in context.
- Limits: scan management and scheduling are not done. XML and CSV only.

**YARA** (`yara`)
- Capture: `yara rules.yar target` (default `Rule file`) or `yara -s` output.
- Extract: rule name, tags, matched file path; `-s` offset lines are skipped.
- Value: `av_detection` events; rule `nyx-1024` raises a high alert. The file
  path is on the event; add the hash manually or from the scan report.
- Limits: a YARA match depends on your rule quality. No rule execution, no
  memory scanning, no rule repository.

**ClamAV** (`clamav`)
- Capture: `clamscan -r /path` or `clamdscan` output.
- Extract: each `<path>: <signature> FOUND` line. Summary lines are ignored.
- Value: `av_detection` events; rules `nyx-1024` and (with YARA) give one
  malware view.
- Limits: does not control `clamd`, does not update signatures.

**Cuckoo Sandbox** (`cuckoo`)
- Capture: the JSON report (`report.json`) from a Cuckoo run.
- Extract: target file name and SHA-256, score, signature names, network hosts
  and HTTP URLs, process count, dropped file count. Score ≥ 7 → malicious,
  ≥ 4 → suspicious, else `no_threats`.
- Value: `sandbox_report` events; rule `nyx-1023` fires for malicious or
  suspicious. The hash lands in `file.hash` for intel correlation.
- Limits: no submission, no analysis. Static fields only from the JSON.

**Any.run** (`anyrun`)
- Capture: the Any.run report JSON (API or export), or a short text summary
  with a verdict line.
- Extract: verdict, scores, signature names, HTTP URLs, process count, sample
  hash. `malicious`/`suspicious` drives severity and `nyx-1023`.
- Value: same shape as Cuckoo so alerts and dashboards treat both sandboxes
  alike.
- Limits: no API connection. Text mode gives a smaller set of fields.

**Ghidra** (`ghidra`)
- Capture: a text export of imports, function names, or strings, for example
  `IMPORT WriteProcessMemory`, `FUNCTION sub_401000 @ 0x401000`.
- Extract: symbol names matched against a fixed list of high-interest APIs
  (injection, download, persistence, ransomware, Linux exec) plus one summary
  event with line and function counts.
- Value: `ghidra_indicator` events; `nyx-1021` fires for injection, download,
  and ransomware APIs.
- Limits: name matching only. No decompilation or control-flow analysis.
  Confirm cross-references in Ghidra before you judge the binary.

**Autopsy** (`autopsy`)
- Capture: a timeline or artifact CSV from Autopsy (columns such as Date,
  Description, User, Path), or a plain text report.
- Extract: date/time, description, user, path, artifact type.
- Value: `forensic_artifact` events with timestamps, attached to the named host
  for investigation and case evidence.
- Limits: format is flexible because Autopsy exports vary by module. CSV with a
  date and a description column is best. Plain text is imported line by line
  without timestamps.

### Threat intelligence

**MISP** (`misp`)
- Capture: a MISP JSON export of one event, a list of events, or a REST search
  response (`response[].Event`).
- Extract: attributes and object attributes whose type maps to an indicator:
  `ip-src`/`ip-dst` → ip, `domain`/`hostname` → domain, `url`/`uri` → url,
  `md5`/`sha1`/`sha256` → hash, `email-*` → email, `filename` → filename.
  `to_ids: true` gives confidence 0.85, else 0.6. Tags are kept.
- Value: two paths:
  1. **Indicators**: `POST /api/indicators/import` with `format: "misp"` stores
     the rows in the indicator table. When an event with a matching source IP,
     destination IP, SHA-256, DNS name, or URL is ingested, the alert risk gets
     the threat-intel factor (×1.20) and the alert shows `threat_intel_match`.
  2. **Artifact import**: `tool: "misp"` writes `intel_indicator` events for the
     record.
- Limits: no MISP API sync, no PUSH, no sightings, no edit. Feed expiry is not
  imported; set `expires_at` yourself when needed.

### Captured lab artifacts

**Metasploit** (`msf_log`)
- Capture: console or log text from an **authorised** test: sessions,
  Meterpreter, stages, exploit/auxiliary/payload module names, handlers.
- Extract: `exploit_attempt` events with the matched activity label, message,
  and IPs.
- Value: `nyx-1022` raises a high alert. Check the target and time against
  authorised tests before escalating.
- Limits: detection only. NYXARA has no Metasploit connector and cannot run
  modules. Import only logs from systems you own or are authorised to test.

## 3. Anomaly and automatic analysis after import

Imported events go through the same pipeline as agent events:

1. **Normalisation**: ECS-style fields (`host.name`, `source.ip`,
   `destination.ip`, `user.name`, `file.hash.sha256`, `url.full`, `dns.question.name`).
2. **Enrichment**: asset created or updated (host, IP, criticality); identity
   created or updated; asset exposure rating from open ports and services.
3. **Detection**: 265 bundled rules. Artifact rules: `nyx-1019` to `nyx-1026`; honeypot, AI guardrail, and network rules: `nyx-1027` to `nyx-1032`.
4. **UEBA-lite**: new source IP per user, off-hours login, dormant account,
   multi-host fan-out, first-seen process per host, event-rate spike per host,
   plus rare process per host. Imported network and endpoint events can trigger
   these checks (for example, a Velociraptor process list or a tcpdump capture
   with a new source).
5. **Threat intel**: source/destination IP, SHA-256, DNS name, and URL are
   matched against the indicator table.
6. **Risk fusion**: rule level and confidence, asset criticality, identity
   privilege, intel match, exposure, corroborating signals. Every factor is
   listed on the alert.
7. **Dedup and suppression**, then **live stream** and **AI/MCP** views.

## 4. Examples

### nmap XML

```xml
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="192.0.2.44" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="3389"><state state="open"/><service name="ms-wbt-server"/></port>
    </ports>
  </host>
</nmaprun>
```

Use target `lab-rdp-01` to name the asset. Rule `nyx-1019` fires.

### Snort fast alert

```text
[**] [1:2000001:1] ET SCAN Example [**] [Classification: Attempted Information Leak] [Priority: 1] 12/01-10:00:00.123456 10.0.0.5:51515 -> 198.51.100.7:443 TCP
```

### OSSEC alert text

```text
** Alert 1764580800.12345: - custom,sshd,
2026 Dec 01 10:00:00 host->/var/log/auth.log
Rule: 5710 (level 10) -> 'sshd: Attempt to login using a non-existent user'
Src IP: 198.51.100.9
```

### OpenVAS XML

```xml
<report><results><result>
  <name>OpenSSH RCE</name><host>192.0.2.10</host><port>22/tcp</port>
  <nvt oid="1.3.6.1.4.1.25623.1.0.1"><name>OpenSSH RCE</name><cvss_base>9.8</cvss_base></nvt>
  <threat>High</threat><severity>9.8</severity>
</result></results></report>
```

### YARA and ClamAV

```text
Malware_Generic /samples/dropper.exe
Eicar-Test-Signature FOUND
```

### MISP JSON

```json
{"Event": {"info": "C2 list", "Attribute": [
  {"type": "ip-dst", "value": "203.0.113.77", "to_ids": true, "Tag": [{"name": "c2"}]}
]}}
```

## 5. Limits and honesty

- Parsers are format-specific and rule-based. A changed tool output format may
  need a parser update. Skipped or unmatched input is reported in `notes`.
- No connector is live: NYXARA does not call search platform, Elasticsearch, Security
  Onion, MISP, Any.run, Cuckoo, Velociraptor, OpenVAS, or Velociraptor APIs.
  You export, then import.
- No tool is executed. No shell action exists.
- Parsers process evidence only.
- Imported events follow retention, enrichment, and tenant isolation like all
  other events.
- The tests cover one example per parser format (`tests/test_tool_parsers.py`).
  Field names vary between versions and deployments; check `notes` on your first
  import of a real export.

## 6. Related documentation

- [detection-guide.md](detection-guide.md) — rule syntax and rule list
- [mcp.md](mcp.md) — let AI agents import artifacts through MCP
- [api.md](api.md) — request and response shapes
- [Detection validation](detection-validation.md)
- [ai-security.md](ai-security.md) — optional local AI runtime
