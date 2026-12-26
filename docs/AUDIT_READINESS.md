# External reviewer starting point

Testing so far is internal. No independent external audit has occurred. Record the commit, configuration, deployment boundary and test data before reproducing a finding.

![Event flow from sources to analyst decisions](assets/flow.svg)

| Review area | Evidence |
|---|---|
| System boundaries | [Architecture](architecture.md), [threat model](threat-model.md), [response decision](adr/0012-operational-safeguards.md) |
| Build inputs | [Runtime CycloneDX](runtime.cdx.json), [license register](third-party.md), [build controls](SUPPLY_CHAIN.md) |
| Findings history | [Security review](SECURITY_REVIEW.md), [prior assessment](PENTEST_FINDINGS.md), [current evidence](PENTEST_FINDINGS_FINAL.md) |
| Reproduction | [API schema](openapi-v1.json), [test inventory](MASTER_CHECKLIST.md), [measurements](MATURITY_REVIEW_REPORT.md) |
| Disclosure and review | [Security policy](../SECURITY.md), [contributing](../CONTRIBUTING.md) |

Use a disposable tenant and synthetic records. Review permissions and audit writes alongside the database transaction that changes state. Trace a closure report to its source records. Check that denial paths preserve current policy. Send sensitive findings privately. Attach a small regression test, observed behavior, expected behavior and proposed rollback to review requests.
