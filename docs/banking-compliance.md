# Bangladesh Bank ICT Security Guidelines: mapping in NYXARA

The compliance page (`GET /api/compliance`) includes a framework named
**Bangladesh Bank ICT Security Guidelines (readiness)**. It maps guidelines themes to evidence
that NYXARA can show from live data.

This is a readiness mapping only. It is not a certification, an audit opinion, or a statement that
your institution meets Bangladesh Bank requirements. Your bank, auditor, and Bangladesh Bank
decide what is required. Check the current circulars and guidelines from Bangladesh Bank before an
audit.

| Guideline theme | Control in mapping | NYXARA evidence |
|---|---|---|
| Asset inventory and classification | 2.1 | Asset list with type, criticality, site, tags |
| Network segmentation and access | 2.6 | Zero-trust decisions, default deny, asset tags |
| Monitoring, log retention, audit | 3.1 | Events, retention setting, hash-chained audit verify |
| Intrusion detection and prevention | 3.4 | IDS/IPS checks, blocked IP list, IDS alerts |
| Email threat detection and blocking | 4.2 | Email checks, sender/domain block list |
| Access control and MFA | 5.1 | RBAC roles, sessions, MFA-enabled account count |
| Incident response and reporting | 6.3 | Cases, tasks, evidence, timeline |
| Backup and recovery | 7.2 | Backup runbook, hot backup, cold folder |
| Vulnerability and update management | 8.1 | Weekly GitHub update check result, update tool with SHA256 |
| Payment channel monitoring | 9.1 | Enabled payment integrations and payment alerts |
| Third-party, breach, dark web exposure | 10.1 | OSINT checks, breach imports, exposure reports |

## Practical setup for a bank

1. Add all servers, network devices, ATMs/switch hosts, and payment hosts as assets with
   criticality. Use tags such as `core`, `dmz`, `atm`, `payment`.
2. Turn on zero trust with default deny. Enable IDS/IPS `block` mode after a test period.
3. Enable email checks in `block` mode for mail gateway events.
4. Add the payment gateway integration (bKash, Nagad, SSLCOMMERZ, card scheme webhook) and forward
   refund, payout, override, and chargeback events.
5. Import breach data or connect HIBP with a key. Run employee exposure checks for privileged staff.
6. Install the CA certificate on teller and admin browsers (see [ca-install.md](ca-install.md)).
7. Keep the audit chain verified and export reports for the audit file.
8. Leave the weekly update check on and apply updates only after SHA256 verification.

## Gaps NYXARA does not cover

- Core banking, ATM switch, and card management systems are external. NYXARA monitors the events
  you send and does not replace those systems' controls.
- No certified HSM, no PCI PIN assessment, no formal SOC 2 or ISO 27001 certificate.
- NYXARA is single-node SQLite in this build. Use tested backups and a hardened server.
