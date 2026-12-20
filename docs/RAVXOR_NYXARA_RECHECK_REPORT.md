# NYXARA 1.3.1 · Maintainer and release recheck

20 December 2026 · NYXARA by Eftekhar Alam Pranto · [Release checks](https://github.com/ravxorsec/NYX4R4/actions) · [Release assets](https://github.com/ravxorsec/NYX4R4/releases/tag/v1.3.1)

## Access decision

Equal administrator access **could not be granted**. The personal repository has one owner. GitHub rejected the admin request with HTTP 422. The write invitation to @Pranto-Sec was pending at the last check before this report. Effective permission was read and @ravxorsec retained admin. Both maintainers are credited in the README, contributor guide, CODEOWNERS and site. The joint review rule is commented because GitHub rejected it until write access is accepted. Only @ravxorsec is active for review routing. No second authenticated account was available to test pushes or administrative settings. See [exact commands, outputs and migration boundary](adr/0007-maintainers.md).

## Findings and fixes

| Observation | Correction and repeatable evidence |
|---|---|
| The 1.3.0 installer copied private checkout permissions, preventing the service account from importing its application. Alpine failed at database initialization. | The installed tree grants the service group read and directory traversal while keeping ownership separate. The virtual environment uses a scoped creation mask. The source remains private. Run test_private_checkout_install_permissions in [test_polish.py](../tests/test_polish.py). |
| Trivy reported CVE-2026-155441 for krb5-libs 1.22.4-r0 with severity unknown and missing advisory details. | A cache-free image build installed 1.22.5-r0. Trivy 0.77.0 returned zero vulnerability entries for the rebuilt image. Rebuild with refreshed distribution packages on subsequent releases. |
| Public project credits named a single account. | Both maintainers now appear on equal terms. Administrative access is recorded separately. |

## Recheck scope

A fresh public clone of 8b689a0 passed installer preflight. The published 1.3.0 checksum attestation verified, five files matched the checksum index, both CycloneDX inventories contained components and a fresh offline install passed on Debian with networking disabled. The 1.3.1 offline candidate also passed installation and both health checks on network-disabled Debian. On the corrected private checkout, Alpine, Ubuntu and Fedora completed installation with both health endpoints returning 200. All 303 local tests passed across four groups (43, 85, 103 and 72). Use the linked GitHub Actions run for the final commit's pass or fail status.

The isolated Chromium walkthrough opened 29 console views, completed a synthetic local exposure lookup and logged no console, HTTP or page errors. It used a temporary lab tenant with local AI disabled. A rendered page does not establish provider interoperability. The [feature checklist](FEATURE_VERIFICATION.md) identifies partial workflows. In particular, firewall policy fixtures do not establish successful changes on external appliances. No customer networks, employee identifiers, external AI models, live bank APIs, native fleets or offensive actions were used.

- [Detection replay](../tests/test_quality.py), [behavioral observations](../tests/test_polish.py), [parsers](../tests/test_tool_parsers.py) and [syslog](../tests/test_syslog.py) exercise synthetic patterns, malformed input and ingestion boundaries. AI authorship, polymorphic malware recall and general parser safety remain unproven.
- [Defense](../tests/test_defense_features.py), [enterprise controls](../tests/test_enterprise.py), [AI approval](../tests/test_ai_automation.py), [MCP](../tests/test_mcp.py), [security](../tests/test_security_audit.py) and [transport](../tests/test_transport.py) cover local policy, injection filters, audit and access controls. Review the [PQC limitations](pqc.md) before relying on a particular TLS negotiation.
- Local mypy checked 48 backend files. Ruff used E9 and F, ShellCheck used warning severity and pip-audit reported no known runtime dependency vulnerabilities. Gitleaks is required on full history before each push.
- Bandit returned 20 medium and 22 low alerts. Semgrep returned five alerts. The wildcard literal is a block exclusion, the temporary path is a replay fixture and the Sigma loader subclasses SafeLoader. SQL queries compose fixed clauses and bind values in the reviewed paths. The agent directory uses mode 0700. URL construction, redirect trust, process invocation and dynamic query changes still warrant human review. No general production clearance follows from these checks.

## Independent verification

Run the [CI commands](../.github/workflows/ci.yml) and [security gate](../tools/security_gate.sh). In a disposable Linux environment clone under umask 077, run bash install.sh --check --no-ai and then bash install.sh --no-ai. Check /healthz and /readyz over the installed TLS endpoint. Verify each release separately with gh attestation verify SHA256SUMS --repo ravxorsec/NYX4R4 followed by sha256sum --strict -c SHA256SUMS. The attested index covers file digests. Individual binaries have no separate detached signatures.
