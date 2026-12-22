# Defensive signals on main

Use a training tenant for the first run. The signed 1.5.2 downloads predate these features. Back up the database before updating. Start the updated application once to create the additional SQLite tables, indexes and indicator queue trigger. Existing events do not acquire fingerprint history retroactively.

## Follow a TLS observation

Send an event through the existing authenticated ingestion endpoint. A single element of the events array can look like this.

```json
{"event_type":"tls","data":{"hostname":"lab-one","src_ip":"192.0.2.1","client_hello":{"version":771,"supported_versions":[772],"ciphers":[4865,4866],"extensions":[43,0,16],"alpn":["h2"]}}}
```

Use decimal integer vectors in wire order. Supply groups with extension 10, point_formats with 11, signature_algorithms with 13 and supported_versions with 43. Transport defaults to TCP. Use quic for decoded QUIC. The decoder skips GREASE, bounds vectors at 512 entries and supports the documented TLS client subset. It does not capture packets, reconstruct fragmented handshakes or produce server fingerprints. Verify decoder compatibility on representative captures before relying on hashes. A sensor may also send ja3 or ja4 strings directly. A valid computed result takes precedence. All observations are untrusted.

Open **Fusion Center → Threat signals**. Repeat the sample from a second address. Select a fingerprint to review hosts, first and last receipt times, counts and matching local intelligence. The entity graph also links hosts and IPs to fingerprints. Add a validated hash under **Threat intel** to enrich subsequent risk scores. Custom rules can match `tls.ja3`, `tls.ja4` and `tls_reputation.ja4.listed`. Multiple IPs raise an investigation signal. Shared TLS libraries, proxies and browser fleets are common. Never infer identity from a hash. History is cumulative per host, IP and fingerprint until that combination ages out under event retention.

## Replay and correlation

New manual indicators trigger immediate review. Other new indicator inserts enter a durable queue. Each maintenance pass processes up to eight per tenant, using only events present before the insert. First observed canary callbacks search by canary ID. First cross-IP reuse searches for the same fingerprint. Replay considers the latest 500 online events, skips normalized records of 65,536 characters or more and stops at four million cumulative characters. It reads mapped fields, not arbitrary substrings or archives. A backfilled alert links prior event rows. Alerts use normal suppression, grouping and scoring. **Correlation and score evidence** shows the latest 25 signal rows with linked case numbers where available.

## Train a local baseline

Under **Fusion Center → Baseline training and software inventory**, enter the site and device type used by the asset inventory. Defaults are Unassigned and workstation. Choose **Review training** and confirm. An administrator can repeat this to replace only that cohort's model. Select **Export model JSON** for a portable numeric model. The service accepts no model uploads. The standard-library scorer in [baseline.py](../backend/nyx4r4/baseline.py) takes the JSON object and the six values from its features function. There is no LLM in the scoring path.

Training uses 32–512 recent events with no linked alerts and at most 32,768 characters of raw JSON per record. Review the period first. Missed attacks can contaminate this proxy for normal traffic. The model uses log-scaled payload size, field count, command length, bytes, dst_port and severity. A tied linear encoder measures reconstruction error. A decision tree learns from normal rows and artificial numeric deviations. Twelve random partition trees measure isolation. Two votes trigger review. Existing behavioral matches get the score in their explanation when both fire. These scores measure novelty and cannot prove malicious intent. The separate identity and per-host UEBA rules still operate.

For drift, review novel alerts as resolved or false positive. After ten reviews the server compares the two latest equal windows of up to 20 reviews each. A rise of at least 20 percentage points produces a drift alert. This tenant-wide reviewed share is affected by analyst selection and is not a population false-positive rate. No automatic retraining occurs.

## Respond to untrusted material

Ingest assigns provenance to the normalized event independently of raw fields. The risk breakdown includes evidence provenance. Model inputs and outputs retain the existing guardrails. Tagged characters, selected lookalikes and bounded nested encodings receive additional checks. The checks are heuristic. MCP validates scoped authorization and records the decision before a handler, rejects flagged arguments and labels returned data untrusted. An explicit responder run on an alert is logged. Flagged or unclassified evidence requires a second reviewer even for an otherwise low-impact playbook step. Existing high-impact gates still apply. Do not treat generated summaries, raw exports or copied text as trusted instructions. There is no general information-flow tracker across external tools.

## Decoys and DLP

Create a token in **Deception**, enter placement host and file or record location, then copy the URL or fake key. An administrator can also POST to `/api/deception/tokens` with kind canary_file or fake_credential, label, host and location. The returned embed object can be stored as a synthetic database record. Use the relative link with your trusted service origin, or present the decoy credential as X-API-Key to POST /deception. Never deploy a real credential. A recorded callback contains placement context and the peer observed by the sensor. A callback cannot establish who opened a file or verify the declared placement. Local reads without callbacks are invisible.

**DLP → Classify text** scans token-shaped strings for Shannon entropy. A warning starts at four bits per character for tokens of at least 20 characters. **Export SARIF** provides up to 100 findings with line numbers and no token values. An optional offline range accepts 35-hex-digit suffix and count lines separated by a colon. Obtain the matching five-character SHA-1 prefix range on authorized infrastructure. Use one candidate and its corresponding range per check. No provider request is made. Text goes to your own NYXARA server. Use synthetic or approved data. No hit establishes only that the supplied range yielded no match.

## Local feeds, software and resolver policy

The following operations use authenticated JSON POST under `/api/signals/` with session CSRF protection. GET `/api/signals` returns the tenant overview. Administrators manage feed, dns, rpz, train and export. Investigators may request inventory, resolve and history.

- **feed** replaces the local advisory snapshot and internal names. Example payload follows. Use authoritative version-matched data. The example is synthetic.

```json
{"items":[{"name":"training-lib","version":"1.0","cve":"CVE-2099-0001","epss":0.68,"kev":true,"published":"2026-01-01"}],"internal":["training-core"]}
```

- An item can instead declare malicious as a boolean true. Maximum 2,000 entries and 50 internal names. The Fusion panel shows top imported EPSS values, distinct KEV-listed CVEs and two seven-day publication counts. Publication dates come from the file. No automatic external fetch occurs.
- **inventory** accepts an empty object for the project Python pins, a host name under host, or a packages array of name and version objects. It returns CycloneDX 1.5, SPDX 2.3 and findings. Matching uses normalized names and exact versions. Internal names are compared with installed names for exact matches, single edits and adjacent swaps. This flags candidates for review without querying public registries. It does not resolve version ranges, infer registry ownership, prove dependency completeness for operating systems or cover tools outside the supplied list.
- The standard Linux agent checks bounded startup directories, visibility differences between procfs, cgroups and sysfs, and its own read/write syscall counters every 15 minutes. Metadata only. Missing permissions, namespaces or transient processes can produce gaps. This is not kernel tracing or proof of a rootkit. Use NYX4R4_PACKAGE_INVENTORY=1 for an optional Debian status-file snapshot, up to 8 MiB and 2,000 packages. Check the partial flag. Other hosts can submit host_inventory events with packages. The inventory panel uses the latest such event for the selected host.
- **dns** defaults off. Example policy follows. An exact host override takes priority over the organization wildcard, then an active domain indicator tagged blocked. Treat users able to modify indicators as DNS policy contributors. Review the list before deployment.

```json
{"enabled":true,"overrides":{"*":{"blocked.example":"sinkhole"},"lab-one":{"blocked.example":"pass"}}}
```

- **resolve** accepts host and domain and returns pass or sinkhole. **rpz** accepts a host and exports exact-name NXDOMAIN response-policy records. Review and deploy them to the appropriate resolver view yourself. No listener, host DNS changes or upstream forwarding are enabled. Verify business exceptions and test rollback before enforcement. Do not deploy on industrial networks without owner approval.
