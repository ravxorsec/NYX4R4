# What the analyst can verify

Desk review on 20 December 2026. Each link describes one workflow. No competitor was benchmarked and a blank comparison is not evidence that another product lacks a capability.

| Reference | Authoring and triage pattern | NYXARA decision | Acceptance test and gap |
|---|---|---|---|
| [Microsoft Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/create-analytics-rules) and Defender XDR | Schedule analytics and group results into incidents | Keep entity, rule, evidence and ownership visible together | Review deduplication, then measure time to assignment. Cross-product incident fusion remains open |
| [Google SecOps](https://docs.cloud.google.com/chronicle/docs/yara-l/getting-started) | Match normalized events across time with YARA-L | Exercise ordered and threshold rules in isolated streams | Reverse a sequence and split a group. No YARA-L compiler or distributed windows |
| [Splunk ES](https://help.splunk.com/en/splunk-enterprise-security-7/risk-based-alerting/7.3/introduction/about-risk-based-alerting-in-splunk-enterprise-security) | Accumulate entity risk | Expose score components and distinguish confidence from measured quality | Inspect an alert and its risk inputs. Long-horizon entity scoring needs calibration |
| [Elastic Security](https://www.elastic.co/docs/solutions/security/detect-and-alert/rule-exceptions) | Narrow recurring matches with exceptions | Keep scoped suppressions separate from rule test labels | Confirm expired exceptions stop suppressing. No automatic promotion of analyst feedback |
| [Wazuh](https://documentation.wazuh.com/current/user-manual/ruleset/testing.html) | Exercise decoders and rules on examples | Replay fixed positive and near-miss inputs using the product matcher | Gate each shipped rule. No decoder or rule corpus parity |

## Priority order

1. Prevent silent loss of coverage. Reject unsupported translations and report failed replay scenarios before accepting content.
2. Make blind spots visible. Identify stale inputs, missing mappings and absent test evidence before tuning thresholds.
3. Protect the control plane. Preserve named approvals, prevent secret disclosure and test tenant separation on new routes.
4. Validate a scale tier under failure before promising distributed operation. Replaying one process cannot establish a clustered service level.

The [source register](third-party.md) separates reference ideas from distributed assets. The [verification matrix](VERIFICATION.md) records delivery boundaries.

For response testing, compare [Wazuh Active Response](https://documentation.wazuh.com/current/user-manual/capabilities/active-response/how-it-works.html) scripts with a NYXARA case, approval and local record. Check the target independently. NYXARA can prepare a proposal without enforcing a firewall change.
