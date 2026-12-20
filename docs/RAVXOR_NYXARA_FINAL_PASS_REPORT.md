# NYXARA 1.4.0 verification record

## Product changes

[ADR 0008](adr/0008-deployment.md) records removal of the team-mode selector, activation logic and public script builder. Detection coverage, local replay and scoped checklists remain. Historical data and compatibility identifiers remain readable. No attack executor was present.

Linux installation separates Training and Deployment, offers runtime module selection, and shows the initial password once in a fresh interactive session. Restrict LAN access before installing. Model setup depends on a working service or available distribution package. Signed scripts require authenticated agent management. Check the signing key independently. The manual covers the initial session, common tasks and service restarts.

Connected deployments use rule confidence plus severity or risk to select case automation. Suggest only is available globally and per rule. Firewall, endpoint isolation and quarantine proposals require independent review. Remote enforcement adapters are absent. [Claim register](CLAIM_VERIFICATION.md) and [presentation notes](PRESENTATION_UPDATE_NOTES.md) describe the wording corrections.

## Evidence and limits

- Baseline 303 tests. The first build passed 315 tests across four groups. The final deployment suite passed 12 cases including the added confidence regression. Run `python -m pytest -q tests` for the combined suite.
- A clone of 0fb7a0e passed 24 container checks across Debian, Ubuntu, Fedora and Alpine. Each ran Training, managed SOC, hybrid, in-house, cloud and air-gapped installation with staged prerequisites. Checks covered preflight, password display and log exclusion, TLS readiness and binding. Air-gapped runs disabled networking. Ubuntu required releasing an inherited pseudo-terminal in the harness. These tests skipped live AI downloads and did not exercise native host reboot.
- Chromium visited the synthetic console, planned coverage and generated an installer. The Linux script verified against the local server key, enrolled and appeared with a heartbeat. Windows PowerShell and macOS signatures were tested locally. Native execution, publisher-signed Windows executables and every possible browser or device combination remain unverified.
- Doctor passed 17 checks. Ruff, mypy and shell checks passed. pip-audit reported no known dependency vulnerabilities. Bandit reported 26 low and 20 medium observations. Semgrep reported five review items involving permissions and URL handling. Treat the scans as review inputs. This is an internal check with no independent certification.
- Release results are recorded by [CI](https://github.com/ravxorsec/NYX4R4/actions) and the [release page](https://github.com/ravxorsec/NYX4R4/releases). No claim of universal deployment readiness is made.

## Access

NYXARA by Eftekhar Alam Pranto. Both @ravxorsec and @Pranto-Sec are credited as maintainers. Equal repository administration is unconfirmed. A personal repository has one owner. [ADR 0007](adr/0007-maintainers.md) records the GitHub restriction. Review routing requires accepted write access.
