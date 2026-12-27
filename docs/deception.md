# Defensive canaries

Use synthetic records only, including regional scenarios. Get site approval, define retention and restrict case access before deploying. Canary tokens log standard access metadata only. NYX4R4 does not attempt to exploit, de-anonymize, or execute code on whoever accesses deception content.

1. Create a tenant canary in the deception console. Keep its token out of tickets and proxy logs. Use a different token for each placement.
2. Link a decoy document to `/deception/{token}` over HTTPS. GET and HEAD count, including link previews. Opening an offline document alone emits nothing. A synthetic API client can instead POST to `/deception` with the token in X-API-Key.
3. For DNS, collect authoritative observations under your own domain. As administrator POST `{"query":"<token>.example.test","resolver":"192.0.2.1"}` to `/api/deception/dns`. Only the reported resolver is visible. Validate the source log separately.
4. Check the recorded event, the nyx-1007 alert and any case opened under the active policy. Training skips the decoy responder. Investigate scanners and shared gateways before containment. Rate limits and correlation can combine or discard repeated hits.

The peer, time, method and bounded client and language headers provide context. Avoid forwarding cookies and credentials. Leave forwarded-address trust off unless a controlled loopback proxy overwrites the headers and direct access is impossible. An optional local NYX4R4_IP_CONTEXT JSON file up to 2 MB can map exact addresses to coarse metadata, for example `{"192.0.2.1":{"region":"Lab","tor_exit":true}}`. Refresh it offline. A relay address cannot identify a person.

Leave NYX4R4_CANARY_BLOCK unset. Setting it to 1 opts into local policy blocking for eligible public fake-key submissions. Links, DNS, known exits and protected OT assets are excluded. Revoke stale decoys and review unexpected hits with the site owner.
