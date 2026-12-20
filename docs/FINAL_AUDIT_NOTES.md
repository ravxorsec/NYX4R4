# Final audit notes

Scope covers [the tracked files](FILE_AUDIT.md) and [public claims](CLAIM_VERIFICATION.md). The corrections below are on main. The existing 1.4.0 download predates them.

- **Approval.** A request for review could continue without pausing unless the author also set an approval flag. Explicit review steps now pause and previews show required approvals. On 1.4.0 set `approval: required` on the review step. Recheck pending runs before resuming.
- **Successive approvals.** The second and later gates paused without showing the target preview. Resumed runs now use the same preview as a dry run, including the quarantine warning. The regression exercises three consecutive gates.
- **Receipts.** Notification, quarantine and collection returned success flags without delivery, endpoint execution or evidence custody. They now return `request_only` with false delivery or queue flags. Verify external work separately. [Regression test](../tests/test_enterprise.py) covers the pause and all three results.
- **Operator guidance.** Corrected the approval table, agent permissions, signed enrollment workflow, obsolete deployment milestones and website wording. The guide lists each playbook’s actual sequence. Local asset tags and identity status do not enforce network or directory changes.
- **API.** Separated HTTP method declarations that generated duplicate operation IDs. Corrected the public canary path and response, setup visibility and agent management permissions.

Checks cover the local suite, source lint, content validation, synthetic console walkthrough, responsive site controls and full-history secret scanning. Vendor connections, native OS execution and external enforcement are outside this audit.
