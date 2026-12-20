# NYXARA 1.5.2 cleanup and verification

## History and publication

The starting branch contained 19 commits from the initial release through PR 22. The [backup tag](https://github.com/ravxorsec/NYX4R4/tree/pre-cleanup-20261220-6343a09) preserves 6343a09. The history already consisted of distinct milestones. No prior commits were squashed, deleted or reattributed. No force push was needed. No tracked source files were deleted. The new work is grouped into a single pull request milestone on main.

The [public repository](https://github.com/ravxorsec/NYX4R4), [Pages site](https://ravxorsec.github.io/NYX4R4/), [build history](https://github.com/ravxorsec/NYX4R4/actions) and [release assets](https://github.com/ravxorsec/NYX4R4/releases/tag/v1.5.2) provide independent publication evidence. GitHub squash-merged [PR 23](https://github.com/ravxorsec/NYX4R4/pull/23) as 21d077f. [CI](https://github.com/ravxorsec/NYX4R4/actions/runs/50658919595), [Pages](https://github.com/ravxorsec/NYX4R4/actions/runs/50658918663) and [release checksums](https://github.com/ravxorsec/NYX4R4/actions/runs/50659316244) passed for this commit.

## Post-publication checks

All 346 tests passed from a fresh checkout. All five downloaded release artifacts matched SHA256SUMS and GitHub verified the attestation for that manifest. Published site files matched the checkout. All 46 public link checks passed and all four README images loaded.

Six offline profiles passed health and readiness checks in local containers. A disposable upgrade from 1.5.1 to 1.5.2 and rollback preserved the test event, report and database integrity. The loopback pilot now runs 1.5.2 after a verified database backup. Two connection resets during startup cleared on retry. Both HTTPS probes returned 200 and 136 runtime files matched the fresh checkout. Installation preflight warned of less than 10 GB free on the test workstation.

## Organization

The [operator hub](README.md) now owns the full guide directory, grouped by task. The root README has a shorter entry table. Prior audit records are indexed separately and retain their date and scope. Reviewed tracked files contained no disposable drafts or commented-out implementation blocks that warranted deletion. The contributor commands now run from one working directory. The security policy distinguishes maintenance from repository ownership. Pages groups the console tour, host investigation, shift handover, threat review, capacity planning, installation and reference material.

## Report fixes

- Reports and History offer complete file downloads. Previews indicate truncation. The API enforces tenant and read permissions, sends attachments with a SHA-256 digest, and records report.download with the digest and byte count. This describes bytes served, not proof of delivery or an external signature.
- A missing file previously appeared as an empty report. Unavailable, linked or mismatched report paths now return 404. Restore the reports folder alongside the database.
- HTML now retains multiple rows, escaped vertical bars and Unicode in their original columns. JSON and CSV include the applicable fleet, risk, open queue, onboarding, audit and integrity evidence.
- The tests cover ten report kinds in four formats, tenant boundaries, missing and linked files, structured evidence and HTML escaping. A test initially used a disallowed hyphen in a tenant slug. The corrected fixture uses an alphanumeric slug without relaxing server validation.

## Checks and limits

The patch adds three tests to the previous 343. Run pytest with PowerShell on PATH. The [CI workflow](https://github.com/ravxorsec/NYX4R4/actions/workflows/ci.yml) also checks native Windows enrollment. Chromium visited 29 synthetic console views, applied and cleared alert filters, generated a shift handover and downloaded the full file. Four website widths, theme controls and planner interactions passed locally. Nine signed-out API reads returned 401. Deployment rejected demo seeding.

Doctor passed 17 checks. Ruff E9/F, backend mypy, ShellCheck warning level and JavaScript syntax passed. Bounded parser exercises completed 4,200 artifact inputs and 200 syslog inputs. Replay retained 38 rule positives and 232 negatives, plus 13 positive and 13 negative behavior examples, with no errors on these synthetic sets. No field accuracy estimate follows.

The dependency and image vulnerability checks reported no known package vulnerabilities. Bandit still reports 22 medium and 26 low findings. Semgrep reports one directory-permission warning and four URL-use advisories. See the [review rationale](FINAL_VERIFICATION_REPORT.md) for context and remaining risks. These scans are not independent certification. No new third-party code or runtime dependency was added.

This patch improves the reporting path across product areas. It does not implement every historical request or independently validate every production connector. See the [master checklist](MASTER_CHECKLIST.md) for unresolved requirements and the distinction between local tests and live hardware or provider evidence.
