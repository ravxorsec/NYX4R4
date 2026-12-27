# Internal vulnerability assessment · service library

Scope was limited to vulnerability assessment. No penetration test, third-party target or exploit execution was included. Inputs were synthetic. Severity below describes operational impact in this product, without a CVSS rating.

| Severity | Finding | Correction and regression |
|---|---|---|
| Medium | A rejected or pending SARIF suppression hid a finding because the importer treated any nonempty suppression list as accepted. | Only an accepted disposition removes the finding. test_suppression_disposition covers accepted, pending and rejected. |
| Medium | Textual false in the scanner ignore flag was treated as truthy and could hide a result. | Only JSON true suppresses a result. test_suppression_disposition checks booleans and a string. |
| Medium | Numeric matchers accepted booleans as codes. Float conversion collapsed adjacent large integer identifiers and could overflow on oversized integers. | Compare integers directly, keep ordinary numeric string support and reject boolean, overflowing and nonfinite comparisons. test_numeric_evidence covers equality and thresholds. |
| Medium | The new specialized scanner rules initially produced a second generic alert for the same event. Ordinary rule grouping also risked combining unrelated finding IDs on a host. | Preserve the source severity floor and finding identity on the named alert. Keep generic handling for other elevated findings. test_scanner_severity_and_fallback, test_import_all and test_review_playbooks_match_linked_alerts check IDs and multiplicity. |
| Low | Calling the parser entry point with a non-text object could raise a type error before validation. | Reject non-text with ValueError. test_all_import_bounds checks all registered readers and both character and byte limits. |
| Low | The console inferred a playbook from consecutive rule numbers, which failed for new service-specific procedures. | Resolve the explicit response hint for published rules against the current tenant's active playbooks. Navigation only filters the list. test_review_playbooks_match_linked_alerts and the browser walkthrough cover this path. |

## Follow-up assessment of intake and automatic response

This follow-up used local code review, synthetic fixtures and an isolated Training server. It did not include penetration testing. The fixes below apply to main after the 1.5.2 tag.

| Severity | Observation | Change and verification |
|---|---|---|
| High | The public HTTP decoy picked the oldest tenant. On a shared node it could display that tenant’s scenario and attribute unrelated visits and response actions to it. | Return 404 on shared nodes, including when the second tenant is suspended. Tenant-specific canary callbacks keep their own routing. See [public decoy ownership](../tests/test_defense_features.py). |
| High | The decoy configuration API accepted two switches without saving them. Even with response off, generic AI case creation could act independently. Training suppression depended on two separate values agreeing. | Store both switches and the audit entry in one transaction. Honor the effective deployment mode. Keep the AI evaluator in Detect mode for built-in sensor hits. [Policy tests](../tests/test_defense_features.py) cover disabled service, audit rollback, reevaluation, zero cases with response off and one with it on. |
| Medium | CLI import, sample seeding and token issuance inferred the oldest tenant even with several tenants configured. | Require an explicit active tenant on shared servers. [Tenant selection tests](../tests/test_tool_parsers.py) check missing, ambiguous and suspended tenants and verify the resulting event and key belong to the chosen tenant. |
| Medium | A parsed artifact batch could consume more than the API budget. | Reserve the parsed count before the first event. [HTTP](../tests/test_tool_parsers.py) and [MCP](../tests/test_mcp.py) tests check the shared minute limit, rejection without partial event writes, queue release and recovery. |
| Medium | Overlapping maintenance runs could process one file twice. A long name or misconfigured archive could break the move after ingestion. Busy queues sent valid reports to the failure folder. | Check archive setup first, serialize passes within one process, shorten long archive names and retain saturated imports for retry. [Drop-folder tests](../tests/test_tool_parsers.py) also check receipts, non-overwrite and UTF-8 validation. |
| Medium | MCP token writes could survive a failed audit append. Invalid Unicode and nonfinite JSON values could reach storage or reply serialization. | Commit key and audit together, validate message depth, strings and numbers before dispatch. [MCP tests](../tests/test_mcp.py) verify rollback and controlled rejection. |
| Low | MCP examples always used plain HTTP on port 9999. The file picker used a different size limit from the server and retained stale text after rejected file selections. | Generate loopback client settings from server configuration. A local bridge check negotiated HTTPS on a non-default port. Chromium verified strict file decoding, byte limits, duplicate-click handling, responsive layout and saved decoy switches. |

### Operator checks after updating

Reapply and read back any decoy switches previously set to off. Earlier versions could record the requested change without storing it. Review existing cases and local blocks separately. This update does not remove historical actions. If the node hosts several tenants, move public HTTP decoy traffic to a dedicated node or use [scoped canaries](deception.md). Configure the [import directory](tool-integrations.md#check-the-drop-folder) for one scheduler process. Filesystem archival and database ingestion do not form one transaction.

## Evidence and scope

- [Source tests](../tests/test_service_evidence.py), [library and malformed-input controls](../tests/test_quality.py), [report import](../tests/test_expansion.py) and [saved artifacts](../tests/test_tool_parsers.py) cover parser limits, labeled results, tenant ingestion, previews and execution on disposable records.
- [Session and authorization tests](../tests/test_security_audit.py), [role matrix](../tests/test_enterprise.py), [provenance](../tests/test_provenance.py) and [response safety](../tests/test_maturity.py) exercise existing defensive contracts. These include tenant scope, recovery, hunt inputs, approval state, model guardrails and concurrent automatic changes.
- Review remains bounded by the configured scanner rules and existing tests. This does not establish exhaustive path, SSRF, injection, XSS or authorization coverage. No production data or active network testing was used.
- Semgrep reported the existing POSIX owner-only directory mode 0700 and SHA-1 for offline suffix lookup with usedforsecurity=False. The former excludes group and other access. The latter maintains the offline input format and does not protect credentials. See [prior triage](SECURITY_REVIEW.md). Windows permissions require a separate host review.
- Ruff uses E9 and F. Mypy checks the backend with the project's compatibility settings. Bandit uses the high-severity gate. The filesystem scan excludes local virtual environments, caches and Git internals. Similarity checks compare normalized local windows and known reference hashes when supplied. No external restricted-source corpus or container image assessment is claimed.
