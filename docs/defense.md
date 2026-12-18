# Defense, zero trust, and layered monitoring

This page covers the defense features in NYXARA. Open **Defense & zero trust** in the console.
All automatic actions are written to the defense action list and the hash-chained audit log.

## Honeypot: detect, monitor, block

The built-in honeypot serves fake files under `/honeypot/<path>`. Any GET or POST is recorded as a
`honeypot_hit` event, raises rule `nyx-1027`, and (for a real hit) runs the auto responder in the
same request:

1. The source IP is added to the block-indicator list. The app middleware returns 403 to that IP.
2. A case is opened (or linked) with the honeypot alerts.
3. The action is recorded in the defense action log and the audit chain.

Loopback and simulated hits are not blocked. Configure it in **Defense & zero trust → Honeypot scenario**:

| Setting | Meaning |
|---|---|
| `scenario` | `generic` (default), `banking`, `retail`, `healthcare`, `education`, `government`, `manufacturing`, `bangladesh` (regional option), or `auto` (choose by country) |
| `organization` | Company or office name used in the fake files |
| `city`, `country` | Location context used in titles and text |
| `auto_respond` | Run the immediate block and case action for real hits |
| `enabled` | Serve and log decoys |

All decoy values are fake. Do not put real data in a decoy.

## Zero trust

`POST /api/defense/zero-trust/evaluate` checks an asset or identity and returns `allow`, `step_up`,
or `deny`. Rules:

- Unmanaged assets are denied by default (`default_deny`).
- Isolated or quarantined assets, and IPs on the block list, are denied.
- Missing agent, inactive agent, MFA missing, plaintext transport, or bad posture lower the score.
- A denied critical asset is tagged `isolated` when `auto_isolate_critical` is on.
- Denied checks create a `zero_trust_denied` event and raise rule `nyx-1034`.

## OSI layers

**Defense & zero trust → OSI layer coverage** maps ingested event types to layers 1–7 and shows the
controls for each layer. A count of 0 means no event was seen for that layer yet; it is not proof
that the layer is safe. Network devices, IoT, and OT assets usually feed layers 2–4 through flow
records and gateway logs.

## IDS / IPS

`POST /api/defense/ids/inspect` checks one event or a list (max 200) for SQL injection, XSS, path
traversal, command injection, sensitive file probes, scanner user agents, port sweeps, risky
service ports, and DNS tunneling or DGA labels. In `detect` mode it only records; in `block` mode
it adds the source IP to the block list. Findings create `ids_alert` events (rule `nyx-1020`).

## Email monitoring

`POST /api/defense/email/analyze` checks SPF/DKIM/DMARC headers, reply-to mismatch, phishing
wording, suspicious links, risky attachments, known malicious hashes, and blocked senders. In
`block` mode it adds the sender and domain (and source IP if given) to the block list. Findings
create `email_threat` events (rule `nyx-1033`).

Send mail gateway events from your mail server or a script to the API. NYXARA does not read a
mailbox by itself.

## Assets: network devices, IoT, mobile, and more

Add assets from the console or `POST /api/defense/assets`. Supported types: `workstation`,
`server`, `network_device`, `iot`, `mobile` (aliases: android, iphone, ipad), `camera`, `printer`,
`plc`, `payment_gateway`, `erp`, `cloud`, `other`. Each type returns a short setup guide.

- **Network devices and IoT**: no agent. Send flow records to `POST /api/network/flows` and
  gateway/syslog events to `POST /api/ingest`.
- **Mobile (Android / iPhone)**: add the employee and device as a `mobile` asset and forward MDM
  or EMM audit events to `/api/ingest` as `mobile_event`. NYXARA does not remote-wipe or control
  devices; that needs your MDM.
- An asset is **monitored** when it has an active agent (agent types) or recent events/agent
  (agentless types). The view lists unmonitored assets.

## Payment gateways and ERP

Open **OSINT & exposure → API integrations**. Payment providers: bKash, Nagad, Rocket,
SSLCOMMERZ, Stripe, PayPal, Adyen, custom. ERP: ERPNext, Odoo, SAP, Oracle ERP, Tally, custom.

1. Add the API key if the provider needs one, set mode `monitor` or `block`, and enable it.
2. Forward events to `POST /api/integrations/<provider>/events` with an ingest API key in the
   `X-API-Key` header.
3. Risky payment events (refund, chargeback, override, amount over threshold, blocked actor/IP)
   raise rule `nyx-1035`. Risky ERP events (privilege or role change, bulk export, vendor change,
   mass delete, audit clear, after-hours change) raise rule `nyx-1036`.

API keys are write-only. The API never returns a saved key.

## CA certificate for browsers

Download `nyx4r4-ca.crt` from the console or `GET /nyx4r4-ca.crt`. See
[docs/ca-install.md](ca-install.md) for Chrome, Edge, Firefox, Safari, Windows, macOS, Linux,
Android, and iOS steps.

## Updates (optional)

The scheduler checks GitHub at most once every seven days and stores the result in
`<data>/update_check.json`. To apply an update:

```bash
python3 tools/update.py
```

The tool shows the release and asks for the SHA256 value shown on the GitHub release page. It
downloads the release asset, hashes it, and compares the hash with your input and with the
release `SHA256SUMS` file. If both match, it extracts the files to `/opt/nyx4r4/app` (or the
current checkout). If the hash does not match, it stops before writing any file.

You can also run `sudo ./install.sh --update` or `python3 -m nyx4r4 update-check`.
