# Validate a detection locally

Use a disposable tenant on your own instance. Open **Coverage** and select ATT&CK techniques relevant to your systems. A mapping indicates a rule references a technique. It cannot tell you whether a sensor sees it.

Generate a checklist for a written scope. For each expected source, check that recent events contain the fields the rule reads. Replay a synthetic match and a near miss locally. Record the rule version, expected result and actual result. A failed positive may indicate a mapping error or absent telemetry. A matching negative needs a narrower condition.

The planner never contacts a target. Replay quality describes only the supplied examples. See [verification](VERIFICATION.md) for limits.
