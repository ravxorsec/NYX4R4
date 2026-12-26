# Detection, response and evidence library · main

**265 bundled rules and 113 playbooks (44 workflow families)** on a fresh main checkout. The previous [snapshot](DETECTION_EXPANSION_REPORT.md) had 183 and 48. Existing tenant edits are preserved. The 2,000-rule goal remains unmet. There is no field accuracy estimate.

See the [service assessment](SERVICE_EXPANSION_AND_VAPT_REPORT.md) for the 263 reviewed detection families. Two pairs of input formats describe shared behaviors.

## Measurements

| Synthetic replay | TP | FP | TN | FN | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|
| 265 rules | 265 | 0 | 1,821 | 0 | 100% | 100% |

The bundled harness checks one positive terminal match per rule. Negative decisions include earlier stream events, near misses and benign logins. New examples exercise changed values and missing fields. These fixtures were developed with the rules. No improvement in real-world error rates can be inferred. Duplicate selector, threshold and sequence tuples fail the library test. Semantic overlap remains possible.

[Library acceptance](../tests/test_quality.py) previews and executes every playbook on disposable synthetic records. It checks typed parameters, case links, task titles, report files, missing inputs and rejection of self-approval. Of these, 52 variants share a two-step pattern with distinct incident checklists and selected report kinds. They are investigation procedures, not 52 different containment mechanisms.

## Conversion and licensing

The [pinned surveys](third-party.md) used the existing offline converter. It now recognizes additional process, image, file and Windows service scopes. Forward Windows records as windows_event with host.os set to windows, the lowercase channel in data.channel and native field names in data. Combining a category with a service remains unsupported. Unmapped conditions and wildcards are rejected instead of loosened.

| Source | YAML inputs | Draft syntax accepted | Rejected | Added from source |
|---|---:|---:|---:|---:|
| SigmaHQ, DRL 1.1 | 4,561 | 625 | 3,936 | 0 |
| macOS CoreSigma, MIT | 125 | 14 | 111 | 0 |

The first license is outside the redistribution allowlist. Six MIT selections are already represented. The remaining eight require stronger context. No new third-party code or rule text was included. Reproduce per-file rejection logs with the [converter](../tools/sigma_convert.py) on each pinned source root.

## Coverage and limits

Use one [operator hub](README.md) for installation, [saved report formats](tool-integrations.md#saved-scanner-reports), investigation and response. The new readers raise review alerts on elevated ratings. NYXARA consumes IDS evidence, scans submitted content, evaluates events and correlates alerts on a shared asset. The correlation window is 15 minutes of arrival time with bounded history. It requires three distinct source labels, rule keys and event types across open medium-or-higher alerts. It does not prove attribution.

Decoy interactions, local block policies, isolation tags and reviewed requests remain distinct from inline IPS, external firewall enforcement and endpoint network isolation. Those external actions were not added or validated. The console uses shared heading icons, table focus cues, reduced-motion behavior and a filterable decision feed. The website uses captures of a local synthetic instance.

## Oversight

Outside Training, alert confidence below 0.8 limits automation to suggestions. Protect mode can open a local case through the shared typed action. Human review remains mandatory for containment. AI Actions shows policy decisions, including first below-threshold declines. Disabled automation, duplicate and inactive evaluations do not create a fresh decision each time. A changed policy during assessment cancels the action.

Oversight checks up to 100 recent Protect decisions per tenant in five minutes. Ten case openings or three openings on alert confidence below 0.8 trigger an AI misbehavior signal. An action type outside the recorded mode also triggers review. These are review thresholds, not proof of compromise or limits on execution. Alerts require a linked event. Monitor decisions are excluded from recursive automation. The [regression suite](../tests/test_expansion.py) uses controlled records for these threshold checks.

## Verification and publication

See the [defensive findings](PENTEST_FINDINGS.md) for fixes, retained findings and assessment boundaries. Check the matching commit in [CI](https://github.com/ravxorsec/NYX4R4/actions/workflows/ci.yml) and [Pages](https://ravxorsec.github.io/NYX4R4/). The publication target is the main branch and documentation site. Tagged downloads and installed servers have separate lifecycles.

Run from the repository root in the test environment.

```bash
python -m pytest -q tests
python tools/validate_content.py
PYTHONPATH=backend python -c 'from nyx4r4.replay import bundled; r=bundled(); print({k:sum(v[k] for v in r.values()) for k in ("tp","fp","tn","fn")})'
```

## Scenario index

Supply the named event type and its structured fields from [replay examples](../detections/replay.json). Aggregates, policy flags, reputation and peer comparisons require upstream evidence. Sending a raw vendor log alone does not populate every field. Open a linked playbook to see both verification tasks.

| Rule | Event type | ATT&CK | Playbook |
|---|---|---|---|
| [nyx-1184](../detections/nyx-1184-root-console-login-without-mfa.yml) | `aws_console` | T1078.004 | [Root console login without MFA](../playbooks/pb-root-console-login-without-mfa.yml) |
| [nyx-1185](../detections/nyx-1185-recovery-vault-retention-shortened-below-policy.yml) | `aws_backup` | T1490 | [Recovery vault retention shortened below policy](../playbooks/pb-recovery-vault-retention-shortened-below-policy.yml) |
| [nyx-1186](../detections/nyx-1186-database-security-group-opened-to-the-internet.yml) | `aws_ec2` | T1133 | [Database security group opened to the internet](../playbooks/pb-database-security-group-opened-to-the-internet.yml) |
| [nyx-1187](../detections/nyx-1187-subscription-ownership-assigned-to-a-guest.yml) | `azure_rbac` | T1098.003 | [Subscription ownership assigned to a guest](../playbooks/pb-subscription-ownership-assigned-to-a-guest.yml) |
| [nyx-1188](../detections/nyx-1188-privileged-authentication-method-reset-by-a-peer.yml) | `entra_auth` | T1556.006 | [Privileged authentication method reset by a peer](../playbooks/pb-privileged-authentication-method-reset-by-a-peer.yml) |
| [nyx-1189](../detections/nyx-1189-suspended-account-retained-an-active-session.yml) | `okta_session` | T1078.004 | [Suspended account retained an active session](../playbooks/pb-suspended-account-retained-an-active-session.yml) |
| [nyx-1190](../detections/nyx-1190-external-delegate-obtained-mailbox-send-rights.yml) | `exchange_audit` | T1098.002 | [External delegate obtained mailbox send rights](../playbooks/pb-external-delegate-obtained-mailbox-send-rights.yml) |
| [nyx-1191](../detections/nyx-1191-restricted-folder-ownership-moved-outside-the-domain.yml) | `workspace_drive` | T1537 | [Restricted folder ownership moved outside the domain](../playbooks/pb-restricted-folder-ownership-moved-outside-the-domain.yml) |
| [nyx-1192](../detections/nyx-1192-long-lived-key-issued-for-a-privileged-service-account.yml) | `gcp_iam` | T1098.001 | [Long-lived key issued for a privileged service account](../playbooks/pb-long-lived-key-issued-for-a-privileged-service-account.yml) |
| [nyx-1193](../detections/nyx-1193-anonymous-caller-listed-cluster-secrets.yml) | `k8s_audit` | T1552.007 | [Anonymous caller listed cluster secrets](../playbooks/pb-anonymous-caller-listed-cluster-secrets.yml) |
| [nyx-1194](../detections/nyx-1194-untrusted-container-wrote-into-a-host-mount.yml) | `container_runtime` | T1611 | [Untrusted container wrote into a host mount](../playbooks/pb-untrusted-container-wrote-into-a-host-mount.yml) |
| [nyx-1195](../detections/nyx-1195-privileged-workload-admitted-despite-a-policy-exception-expiry.yml) | `admission_review` | T1610 | [Privileged workload admitted despite a policy exception expiry](../playbooks/pb-privileged-workload-admitted-despite-a-policy-exception-expiry.yml) |
| [nyx-1196](../detections/nyx-1196-published-release-tag-moved-to-an-unsigned-digest.yml) | `registry_audit` | T1195.002 | [Published release tag moved to an unsigned digest](../playbooks/pb-published-release-tag-moved-to-an-unsigned-digest.yml) |
| [nyx-1197](../detections/nyx-1197-private-dependency-resolved-from-public-registry.yml) | `package_resolution` | T1195.002 | [Private dependency resolved from public registry](../playbooks/pb-private-dependency-resolved-from-public-registry.yml) |
| [nyx-1198](../detections/nyx-1198-installed-version-matches-a-confirmed-malicious-package.yml) | `software_review` | T1195.002 | [Installed version matches a confirmed malicious package](../playbooks/pb-installed-version-matches-a-confirmed-malicious-package.yml) |
| [nyx-1199](../detections/nyx-1199-untrusted-fork-accessed-protected-pipeline-secrets.yml) | `ci_audit` | T1552.001 | [Untrusted fork accessed protected pipeline secrets](../playbooks/pb-untrusted-fork-accessed-protected-pipeline-secrets.yml) |
| [nyx-1200](../detections/nyx-1200-unapproved-write-deploy-key-added-to-a-protected-repository.yml) | `git_audit` | T1098.004 | [Unapproved write deploy key added to a protected repository](../playbooks/pb-unapproved-write-deploy-key-added-to-a-protected-repository.yml) |
| [nyx-1201](../detections/nyx-1201-vpn-accepted-a-revoked-client-certificate.yml) | `fortigate_vpn` | T1133 | [VPN accepted a revoked client certificate](../playbooks/pb-vpn-accepted-a-revoked-client-certificate.yml) |
| [nyx-1202](../detections/nyx-1202-quarantined-device-granted-internal-vpn-access.yml) | `paloalto_globalprotect` | T1078 | [Quarantined device granted internal VPN access](../playbooks/pb-quarantined-device-granted-internal-vpn-access.yml) |
| [nyx-1203](../detections/nyx-1203-router-management-session-from-an-unapproved-vlan.yml) | `cisco_aaa` | T1021.004 | [Router management session from an unapproved VLAN](../playbooks/pb-router-management-session-from-an-unapproved-vlan.yml) |
| [nyx-1204](../detections/nyx-1204-unauthenticated-proxy-opened-on-a-wan-interface.yml) | `router_config` | T1090.001 | [Unauthenticated proxy opened on a WAN interface](../playbooks/pb-unauthenticated-proxy-opened-on-a-wan-interface.yml) |
| [nyx-1205](../detections/nyx-1205-remote-desktop-forwarded-from-wan-to-a-domain-controller.yml) | `pfsense_nat` | T1021.001 | [Remote desktop forwarded from WAN to a domain controller](../playbooks/pb-remote-desktop-forwarded-from-wan-to-a-domain-controller.yml) |
| [nyx-1206](../detections/nyx-1206-untrusted-switch-port-issued-dhcp-offers.yml) | `dhcp_snooping` | T1557.003 | [Untrusted switch port issued DHCP offers](../playbooks/pb-untrusted-switch-port-issued-dhcp-offers.yml) |
| [nyx-1207](../detections/nyx-1207-corporate-ssid-clone-advertised-an-unauthorized-dhcp-gateway.yml) | `wifi_controller` | T1557.003 | [Corporate SSID clone advertised an unauthorized DHCP gateway](../playbooks/pb-corporate-ssid-clone-advertised-an-unauthorized-dhcp-gateway.yml) |
| [nyx-1208](../detections/nyx-1208-amplified-dns-replies-converged-on-one-destination.yml) | `flow_window` | T1498.002 | [Amplified DNS replies converged on one destination](../playbooks/pb-amplified-dns-replies-converged-on-one-destination.yml) |
| [nyx-1209](../detections/nyx-1209-half-open-connections-saturated-a-public-service.yml) | `tcp_window` | T1498.001 | [Half-open connections saturated a public service](../playbooks/pb-half-open-connections-saturated-a-public-service.yml) |
| [nyx-1210](../detections/nyx-1210-high-entropy-subdomains-with-sustained-unique-labels.yml) | `dns_window` | T1071.004 | [High-entropy subdomains with sustained unique labels](../playbooks/pb-high-entropy-subdomains-with-sustained-unique-labels.yml) |
| [nyx-1211](../detections/nyx-1211-unencrypted-transfer-crossed-the-restricted-network-boundary.yml) | `flow_export` | T1048.003 | [Unencrypted transfer crossed the restricted network boundary](../playbooks/pb-unencrypted-transfer-crossed-the-restricted-network-boundary.yml) |
| [nyx-1212](../detections/nyx-1212-reused-ja3-associated-with-blocked-infrastructure-on-a-new-host.yml) | `tls_review` | T1071.001 | [Reused JA3 associated with blocked infrastructure on a new host](../playbooks/pb-reused-ja3-associated-with-blocked-infrastructure-on-a-new-host.yml) |
| [nyx-1213](../detections/nyx-1213-known-ja4-observed-on-a-plaintext-only-service.yml) | `tls_review` | T1571 | [Known JA4 observed on a plaintext-only service](../playbooks/pb-known-ja4-observed-on-a-plaintext-only-service.yml) |
| [nyx-1214](../detections/nyx-1214-protected-documents-renamed-alongside-recovery-notes.yml) | `edr_window` | T1486 | [Protected documents renamed alongside recovery notes](../playbooks/pb-protected-documents-renamed-alongside-recovery-notes.yml) |
| [nyx-1215](../detections/nyx-1215-recovery-catalog-erased-outside-maintenance.yml) | `endpoint_backup` | T1490 | [Recovery catalog erased outside maintenance](../playbooks/pb-recovery-catalog-erased-outside-maintenance.yml) |
| [nyx-1216](../detections/nyx-1216-system-service-image-points-to-a-writable-share.yml) | `windows_service` | T1543.003 | [System service image points to a writable share](../playbooks/pb-system-service-image-points-to-a-writable-share.yml) |
| [nyx-1217](../detections/nyx-1217-root-schedule-references-a-world-writable-executable.yml) | `linux_cron` | T1053.003 | [Root schedule references a world-writable executable](../playbooks/pb-root-schedule-references-a-world-writable-executable.yml) |
| [nyx-1218](../detections/nyx-1218-unsigned-startup-entry-points-to-removable-storage.yml) | `endpoint_startup` | T1547.001 | [Unsigned startup entry points to removable storage](../playbooks/pb-unsigned-startup-entry-points-to-removable-storage.yml) |
| [nyx-1219](../detections/nyx-1219-untrusted-process-modified-a-protected-process-and-created-a-thread.yml) | `edr_process` | T1055 | [Untrusted process modified a protected process and created a thread](../playbooks/pb-untrusted-process-modified-a-protected-process-and-created-a-thread.yml) |
| [nyx-1220](../detections/nyx-1220-critical-service-stopped-with-automatic-recovery-disabled.yml) | `service_state` | T1489 | [Critical service stopped with automatic recovery disabled](../playbooks/pb-critical-service-stopped-with-automatic-recovery-disabled.yml) |
| [nyx-1221](../detections/nyx-1221-critical-host-unreachable-from-two-independent-monitors.yml) | `availability_window` | T1489 | [Critical host unreachable from two independent monitors](../playbooks/pb-critical-host-unreachable-from-two-independent-monitors.yml) |
| [nyx-1222](../detections/nyx-1222-workstation-account-wrote-an-executable-to-a-peer-admin-share.yml) | `smb_audit` | T1021.002 | [Workstation account wrote an executable to a peer admin share](../playbooks/pb-workstation-account-wrote-an-executable-to-a-peer-admin-share.yml) |
| [nyx-1223](../detections/nyx-1223-retired-ssh-key-accepted-by-a-production-host.yml) | `ssh_auth` | T1021.004 | [Retired SSH key accepted by a production host](../playbooks/pb-retired-ssh-key-accepted-by-a-production-host.yml) |
| [nyx-1224](../detections/nyx-1224-high-cohort-novelty-coincided-with-a-privileged-session-from-a-new-network.yml) | `entity_review` | T1078 | [High cohort novelty coincided with a privileged session from a new network](../playbooks/pb-high-cohort-novelty-coincided-with-a-privileged-session-from-a-new-network.yml) |
| [nyx-1225](../detections/nyx-1225-departing-account-exported-records-above-peer-range.yml) | `records_window` | T1119 | [Departing account exported records above peer range](../playbooks/pb-departing-account-exported-records-above-peer-range.yml) |
| [nyx-1226](../detections/nyx-1226-classified-files-copied-to-unregistered-removable-media.yml) | `dlp_device` | T1052.001 | [Classified files copied to unregistered removable media](../playbooks/pb-classified-files-copied-to-unregistered-removable-media.yml) |
| [nyx-1227](../detections/nyx-1227-regulated-archive-uploaded-to-personal-storage.yml) | `dlp_cloud` | T1567.002 | [Regulated archive uploaded to personal storage](../playbooks/pb-regulated-archive-uploaded-to-personal-storage.yml) |
| [nyx-1228](../detections/nyx-1228-restricted-content-accepted-by-an-unapproved-model-provider.yml) | `ai_gateway` | T1567 | [Restricted content accepted by an unapproved model provider](../playbooks/pb-restricted-content-accepted-by-an-unapproved-model-provider.yml) |
| [nyx-1229](../detections/nyx-1229-tool-read-confidential-local-files-beyond-its-granted-paths.yml) | `mcp_review` | T1005 | [Tool read confidential local files beyond its granted paths](../playbooks/pb-tool-read-confidential-local-files-beyond-its-granted-paths.yml) |
| [nyx-1230](../detections/nyx-1230-automated-tool-enumerated-records-beyond-its-approved-quota.yml) | `agent_window` | T1119 | [Automated tool enumerated records beyond its approved quota](../playbooks/pb-automated-tool-enumerated-records-beyond-its-approved-quota.yml) |
| [nyx-1231](../detections/nyx-1231-invoice-beneficiary-changed-after-independent-approval.yml) | `payment_review` | T1657 | [Invoice beneficiary changed after independent approval](../playbooks/pb-invoice-beneficiary-changed-after-independent-approval.yml) |
| [nyx-1232](../detections/nyx-1232-delivered-sign-in-link-impersonated-a-protected-brand.yml) | `mail_review` | T1566.002 | [Delivered sign-in link impersonated a protected brand](../playbooks/pb-delivered-sign-in-link-impersonated-a-protected-brand.yml) |
| [nyx-1233](../detections/nyx-1233-decoy-database-credential-accepted-outside-the-test-environment.yml) | `decoy_review` | T1552.001 | [Decoy database credential accepted outside the test environment](../playbooks/pb-decoy-database-credential-accepted-outside-the-test-environment.yml) |
| [nyx-1234](../detections/nyx-1234-one-source-contacted-multiple-decoy-services.yml) | `deception_window` | T1046 | [One source contacted multiple decoy services](../playbooks/pb-one-source-contacted-multiple-decoy-services.yml) |
| [nyx-1235](../detections/nyx-1235-privileged-remote-access-remained-enabled-past-mfa-exception-expiry.yml) | `control_review` | T1556.006 | [Privileged remote access remained enabled past MFA exception expiry](../playbooks/pb-privileged-remote-access-remained-enabled-past-mfa-exception-expiry.yml) |
| [nyx-1236](../detections/nyx-1236-backup-immutability-disabled-on-protected-vault.yml) | `vault_change` | T1490 | [Recovery vault integrity](../playbooks/pb-vault-integrity.yml) |
| [nyx-1237](../detections/nyx-1237-last-offsite-recovery-replica-deleted.yml) | `replica_change` | T1490 | [Recovery vault integrity](../playbooks/pb-vault-integrity.yml) |
| [nyx-1238](../detections/nyx-1238-encrypted-database-snapshot-shared-with-external-account.yml) | `snapshot_share` | T1537 | [Cross-account snapshot transfer](../playbooks/pb-snapshot-boundary.yml) |
| [nyx-1239](../detections/nyx-1239-backup-copied-to-an-unapproved-tenant.yml) | `vault_copy` | T1537 | [Cross-account snapshot transfer](../playbooks/pb-snapshot-boundary.yml) |
| [nyx-1240](../detections/nyx-1240-unapproved-signing-credential-added-to-a-production-workload.yml) | `workload_credential` | T1098.001 | [Workload privilege review](../playbooks/pb-workload-access.yml) |
| [nyx-1241](../detections/nyx-1241-build-identity-granted-permanent-organization-administrator-rights.yml) | `role_binding` | T1098.003 | [Workload privilege review](../playbooks/pb-workload-access.yml) |
| [nyx-1242](../detections/nyx-1242-release-promoted-despite-failed-provenance-verification.yml) | `release_promotion` | T1195.002 | [Build chain integrity](../playbooks/pb-build-integrity.yml) |
| [nyx-1243](../detections/nyx-1243-private-dependency-resolved-from-a-public-registry-during-release.yml) | `build_resolution` | T1195.002 | [Build chain integrity](../playbooks/pb-build-integrity.yml) |
| [nyx-1244](../detections/nyx-1244-anonymous-download-of-a-restricted-object-succeeded.yml) | `object_access` | T1530 | [Confidential object access](../playbooks/pb-object-exposure.yml) |
| [nyx-1245](../detections/nyx-1245-revoked-sharing-link-still-returned-confidential-content.yml) | `link_access` | T1530 | [Confidential object access](../playbooks/pb-object-exposure.yml) |
| [nyx-1246](../detections/nyx-1246-secret-scanner-flagged-a-committed-credential.yml) | `scanner_finding` | T1552.001 | [Repository credential exposure](../playbooks/pb-secret-history.yml) |
| [nyx-1247](../detections/nyx-1247-critical-dependency-reported-in-package-inventory.yml) | `scanner_finding` | T1195.002 | [Critical dependency triage](../playbooks/pb-scanner-priority.yml) |
| [nyx-1248](../detections/nyx-1248-static-analysis-flagged-disabled-server-certificate-verification.yml) | `scanner_finding` | T1557 | [Protection policy drift](../playbooks/pb-policy-rollback.yml) |
| [nyx-1249](../detections/nyx-1249-aws-audit-event-selector-replaced-with-an-empty-management-scope.yml) | `cloudtrail` | T1685.002 | [Protection policy drift](../playbooks/pb-policy-rollback.yml) |
| [nyx-1250](../detections/nyx-1250-azure-security-pricing-reduced-to-free-on-production-subscription.yml) | `azure_activity` | T1685 | [Protection policy drift](../playbooks/pb-policy-rollback.yml) |
| [nyx-1251](../detections/nyx-1251-unapproved-tenant-wide-offline-mail-consent.yml) | `entra_audit` | T1098.002 | [Delegated access investigation](../playbooks/pb-delegation-review.yml) |
| [nyx-1252](../detections/nyx-1252-successful-replacement-of-federation-signing-material-outside-a-change-window.yml) | `okta_system_log` | T1556 | [Protection policy drift](../playbooks/pb-policy-rollback.yml) |
| [nyx-1253](../detections/nyx-1253-production-secret-version-destroyed-by-a-nonowner.yml) | `gcp_audit` | T1485 | [Irreversible loss review](../playbooks/pb-loss-review.yml) |
| [nyx-1254](../detections/nyx-1254-unauthenticated-kubernetes-caller-created-a-service-account-token.yml) | `kubernetes_audit` | T1552.007 | [Delegated access investigation](../playbooks/pb-delegation-review.yml) |
| [nyx-1255](../detections/nyx-1255-endpoint-agent-stopped-reporting-after-tamper-protection-removal.yml) | `edr_window` | T1685 | [Protection policy drift](../playbooks/pb-policy-rollback.yml) |
| [nyx-1256](../detections/nyx-1256-large-completed-smtp-transfer-with-small-return-flow.yml) | `network_connection` | T1048.003 | [Unexpected boundary crossing](../playbooks/pb-boundary-review.yml) |
| [nyx-1257](../detections/nyx-1257-remote-tunnel-routes-sensitive-traffic-outside-the-corporate-gateway.yml) | `fortigate_vpn` | T1133 | [Unexpected boundary crossing](../playbooks/pb-boundary-review.yml) |
| [nyx-1258](../detections/nyx-1258-globalprotect-client-retains-internal-access-after-session-revocation.yml) | `paloalto_globalprotect` | T1078 | [Unexpected boundary crossing](../playbooks/pb-boundary-review.yml) |
| [nyx-1259](../detections/nyx-1259-router-dns-redirection-sends-internal-requests-to-an-unapproved-resolver.yml) | `router_config` | T1557 | [Unexpected boundary crossing](../playbooks/pb-boundary-review.yml) |
| [nyx-1260](../detections/nyx-1260-backup-segment-sent-bulk-smb-data-to-a-public-destination.yml) | `firewall` | T1048 | [Unexpected boundary crossing](../playbooks/pb-boundary-review.yml) |
| [nyx-1261](../detections/nyx-1261-industrial-controller-program-erased-outside-maintenance.yml) | `ot_change` | T1485 | [Protection policy drift](../playbooks/pb-policy-rollback.yml) |
| [nyx-1262](../detections/nyx-1262-restricted-attachment-submitted-to-a-public-model-through-a-browser-extension.yml) | `dlp_browser` | T1567 | [Model disclosure review](../playbooks/pb-model-disclosure.yml) |
| [nyx-1263](../detections/nyx-1263-unapproved-model-tool-returned-protected-records-across-organizations.yml) | `mcp_review` | T1213 | [Model disclosure review](../playbooks/pb-model-disclosure.yml) |
| [nyx-1264](../detections/nyx-1264-decoy-signing-key-used-to-sign-an-artifact-outside-the-lab.yml) | `decoy_review` | T1195.002 | [Decoy access verification](../playbooks/pb-decoy-use.yml) |
| [nyx-1265](../detections/nyx-1265-production-storage-recovery-points-expired-under-an-unapproved-lifecycle-rule.yml) | `control_review` | T1490 | [Irreversible loss review](../playbooks/pb-loss-review.yml) |

## Rejection counts by reason

### sigma

- missing title (490)
- unsupported service scope (566)
- unmapped log source (696)
- condition expansion (1497)
- missing technique or unsupported status (153)
- unsupported modifier or duplicate field (165)
- unmapped field (206)
- non-mapping selection (120)
- wildcard, placeholder or unsupported value (36)
- ComposerError (4)
- size limit (1)
- duplicate mapping (1)
- unsupported source keys (1)

### macos-coresigma

- missing title (37)
- unsupported condition (6)
- special rule type (7)
- unmapped log source (20)
- non-mapping selection (2)
- unsupported modifier or duplicate field (2)
- condition expansion (10)
- missing technique or unsupported status (2)
- wildcard, placeholder or unsupported value (2)
- unmapped field (3)
- unsupported service scope (20)
