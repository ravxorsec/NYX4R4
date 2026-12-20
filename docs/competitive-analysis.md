# Compare workflows with a typical SIEM or SOAR

Use identical authorized samples, analyst roles and retention windows. Record elapsed time and missed evidence.

| Task | NYXARA check | Boundary to compare |
|---|---|---|
| Collect | Inspect normalized fields and the original source | Supported formats and parse failures |
| Investigate | Follow a saved alert filter to a host in Fusion Center | Retained evidence and tenant permissions |
| Tune | Replay a known match and a benign near miss | Synthetic scores cannot predict production precision |
| Respond | Preview a playbook and inspect the approval history | Request-only steps require independent confirmation |
| Recover | Restore a backup on a separate host | Single-node SQLite has no built-in failover |
