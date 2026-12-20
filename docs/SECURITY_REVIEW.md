# 1.3 focused security review

The checks cover local fixtures and source review. This is an internal assessment. See [feature checks](FEATURE_VERIFICATION.md) and [deployment limits](VERIFICATION.md).

| Risk | Change | Regression evidence |
|---|---|---|
| High · employee information sent to external providers unexpectedly | Require explicit online request, authorization reference and tenant domain scope. Restrict outbound profiles and redirects. | test_polish.py provider scope |
| Medium · grouped alerts could lose the reason for peak risk | Keep the corresponding breakdown and elevate severity | test_polish.py grouped evidence |
| Medium · concurrent case creation and partial records | One transaction for incident and linked records | test_polish.py atomicity |
| Medium · operator secrets in terminal capture | Use the initial-admin.txt path and protected key output | test_polish.py installer contract |
| Medium · agent download integrity | Verify SHA-256 before use. Trust the installer origin separately. | test_polish.py digest check |
| Medium · incorrect case list and exposure routes | Scope list children to tenant, fetch observations on detail only and route console requests through defense | test_ai_automation.py and test_polish.py |

Online exposure checks default to local processing. Set NYX4R4_OSINT_SCOPE to a JSON object such as {"tenant-id":["example.invalid"]} only after written approval. The authorization field is a reference, so keep the signed record separately. Limit retention of reports and audit records under local policy. Dedicated subject expiry and independent consent verification remain open.

## Scanner triage

The initial Semgrep review produced five alerts. The agent directory uses owner-only 0700. URL construction in defense, updater and update CLI requires review of configured origins and egress controls. Bandit reported 20 medium and 22 low items including URL openers, SQL composition, YAML loading, bind addresses, temporary paths and subprocess calls. Findings remain subject to manual review. No blanket suppression or independent clearance. Restrict outbound traffic, use trusted release origins and keep listeners on loopback during evaluation. Scan downloaded artifacts separately.

Keep response proposals approval-bound. Preserve observed peer addresses as evidence of a connection only. A relay, VPN or shared address cannot establish identity. No client execution, attribution behind a relay or remote device access is part of this review.
