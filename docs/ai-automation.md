# Local AI automation

NYX4R4 has a local AI automation engine that detects and contains malicious activity locally by default. It runs inside the server after a new alert is stored, and it can also run on open alerts on demand.

## Modes

| Mode | What it does |
|---|---|
| `detect` (default) | Reads qualifying alerts, extracts validated indicators, records a decision, and shows the actions that protect mode would take. It changes no block list, asset, identity, or case. |
| `protect` | An admin grant. It blocks validated indicators, isolates hosts, disables identities, and opens a case for each qualifying alert. |

Admins choose the mode in **AI automation** in the console, or with `PATCH /api/ai/automation`. Only admins can change the policy. Users with the `respond` capability can run it on open alerts. Every decision and action is in the audit chain and the defense action log.

## What protect mode can do

- Block a source IP.
- Block a domain (from DNS, URL, or a URL in a command line).
- Block an email sender. Domain blocking requires separate domain evidence and permission.
- Block a file hash (SHA-256 or MD5).
- Isolate a host by adding the `isolated` tag. Zero trust then denies it.
- Disable an identity by setting its status to `disabled`.
- Open an incident case linked to the alert.

Indicators come from the alert entity and linked events. Each value is validated before use. Loopback, link-local, multicast and unspecified addresses are always excluded. Other non-global addresses require **Allow blocking private IPs**. Internal asset hostnames are not blocked as domains. A model cannot add targets or actions.

These changes apply inside NYX4R4. Enforcing them on a firewall, endpoint or external identity provider requires a separate integration. Review telemetry sources before enabling protection. A validated address can still belong to an innocent party.

## Safety controls

- **Threshold:** an alert must meet `min_severity` or `min_risk`.
- **Local-only guard:** when `local_only` is on (default), protect mode only acts if the AI endpoint is on loopback (`127.0.0.1`, `localhost`, `::1`). Both modes suppress model calls to remote endpoints under this setting. Disabling it permits alert data to leave the host when model review is enabled. Model requests bypass environment proxies, reject redirects and limit responses to 4 MiB. In protect mode a remote endpoint with local-only enabled records `skipped_local_only` and changes nothing.
- **Per-action switches:** turn off IP, domain, email, hash, host, identity, or case actions separately.
- **Idempotent:** the engine skips alerts already evaluated in the same mode. A forced re-run does not duplicate blocks or cases.
- **No recursion:** AI automation does not ingest new events. It writes defense actions, decisions, cases, and audit entries only.
- **Optional local model:** with `use_model` on, the configured local model writes a short review. The guardrail checks it. Its text is stored as an assessment and never selects a target.

## API

| Method | Path | Capability | Notes |
|---|---|---|---|
| GET | `/api/ai/automation` | read | Config, privileges, endpoint, stats, recent decisions |
| PATCH | `/api/ai/automation` | admin | Update one or more policy fields |
| POST | `/api/ai/automation/run` | respond | Body `{alert_id?, force?}`; evaluate open alerts |
| GET | `/api/ai/automation/decisions?limit=` | read | Decision history |

Config fields: `enabled` (default true), `mode` (`detect` or `protect`), `min_severity`, `min_risk` (1–100), `max_per_run` (1–100), `local_only`, `use_model`, `block_ips`, `block_domains`, `block_emails`, `block_hashes`, `isolate_hosts`, `disable_users`, `open_case`, `allow_private_ips`.

## Limits

- This engine is deterministic policy code with bounded privileges, not an autonomous agent that writes new rules or scripts.
- It acts only on indicators present in linked events or the alert entity. It does not collect extra telemetry from endpoints or network devices.
- Isolation and identity disable change NYX4R4 policy records. The endpoint agent refuses network collection on an isolated host. Identity status does not lock an OS account or a separate identity provider.
- Domain and email blocking applies to the tenant block list and matching paths. It does not push firewall or mail-gateway rules by itself.
- The model review is optional. Real model calls need a running local Ollama endpoint and a pulled model. Tests verify the deterministic path and the optional model path with a stub.
