# Architecture

## 1. Style

NYXARA is an API-first, event-driven, modular monolith: one FastAPI process with clear module boundaries, a static browser console, and an optional endpoint agent. The specification's service catalog (30 separately deployable services) is implemented as modules inside one deployable for the minimal profile. The boundaries are kept clean so modules can split into services without interface changes.

## 2. Module map

| Module | File | Responsibility |
|---|---|---|
| Configuration | `nyx4r4/config.py` | Environment settings, data directory, secret key, TLS, profile |
| Store | `nyx4r4/db.py` | SQLite schema with migrations, transaction helper, JSON helpers |
| Security | `nyx4r4/security.py` | Argon2id, TOTP, recovery codes, sessions, CSRF, rate limiter, hash-chained audit |
| Auth | `nyx4r4/auth.py` | Session resolution, tenant context, capability checks, lockout, challenges |
| Models | `nyx4r4/models.py` | Roles, capabilities, request shapes, levels |
| Detection | `nyx4r4/detection.py` | Sigma-subset parser and evaluator, thresholds, sequences, rule engine cache |
| Risk | `nyx4r4/risk.py` | Explainable score with factors and inputs |
| Pipeline | `nyx4r4/pipeline.py` | Ingest → normalise → enrich → detect → fuse; hunting; metrics; backpressure |
| SOAR | `nyx4r4/soar.py` | Playbook parser, typed action catalog, blast radius, runs, approvals |
| Guardrail | `nyx4r4/guardrail.py` | Injection and secret patterns, redaction, data classification, MCP policy |
| Detection validation | Coverage API | Technique catalog, mapping and planning |
| Compliance | `nyx4r4/compliance.py` | Framework-to-evidence mapping with live status |
| Reports | `nyx4r4/reports.py` | Report builder, Markdown/HTML/JSON/CSV writers |
| Seed | `nyx4r4/seed.py` | Bootstrap admin, content import, labelled demo data |
| API | `nyx4r4/routes_*.py` | REST endpoints grouped by area |
| App | `nyx4r4/app.py` | Middleware (CSP, headers, CSRF), static console, health, metrics |

## 3. Event pipeline (implemented order)

1. **Collect** — `POST /api/ingest` with `X-API-Key` (tenant API key or agent token), or `POST /api/ai/calls` for AI activity.
2. **Authenticate and scope** — key hash lookup; rate limiter; tenant ID fixed by the key.
3. **Validate** — body must contain 1–500 event objects; fields are bounded.
4. **Backpressure** — an in-process counter rejects with HTTP 429 when `NYX4R4_INGEST_QUEUE_LIMIT` is reached and increments `dropped`. No silent drops.
5. **Preserve raw** — the raw payload is written to `events.raw_json` before normalisation.
6. **Normalise** — an ECS-style view (host, user, process, file, source, destination, dns, url, event, cloud, registry) is built from dotted fields and common aliases. Raw stays untouched.
7. **Enrich** — host or IP creates or matches an asset; user creates or matches an identity; threat-intel match is checked against live indicators.
8. **Detect** — the tenant's published rules run: field matchers, boolean conditions, threshold aggregation, ordered sequences.
9. **Fuse** — dedup key `rule_key|entity`; an open alert for the same key is updated (count, last_seen, max risk) instead of duplicated. Suppressions with expiry are honoured.
10. **Score** — explainable risk with stored factors; alert severity never falls below the rule level.
11. **Persist** — event, alert, link table, notification record, audit entry.
12. **Notify** — an in-app notification record is queued; no outbound call inside the ingest path, so a slow mail server cannot slow detection.

## 4. Data model

Tables: `tenants`, `users`, `sessions`, `api_keys`, `login_challenges`, `assets`, `identities`, `agents`, `enrollment_tokens`, `events`, `rules`, `alerts`, `alert_events`, `incidents`, `incident_alerts`, `tasks`, `evidence`, `comments`, `timeline`, `playbooks`, `runs`, `indicators`, `suppressions`, `ai_assets`, `mcp_servers`, `ai_calls`, `policies`, `audit_events`, `notification_channels`, `reports`, `red_authorizations`, `mode_state`, `settings`, `counters`, `schema_migrations`.

Every tenant-owned row carries `tenant_id`. IDs are UUID strings except `events.id` (autoincrement) and `audit_events.id` (autoincrement for chain order). Timestamps are UTC ISO-8601 strings (`...Z`). JSON columns hold structured detail with sorted keys for deterministic hashing.

## 5. Trust boundaries

```text
[Untrusted network] --TLS--> [Reverse proxy / console 127.0.0.1:9999]
                                   │  session cookie + CSRF
                                   ▼
                          [Authenticated console user]  (role capabilities)
[Endpoints] --TLS + agent token--> [Ingest]  (tenant fixed by key)
[AI agents] --TLS + API key--> [AI call endpoint]  (guardrail + MCP policy)
                                   │
                                   ▼
                      [SQLite store: data/nyx4r4.db]  (0600, service user)
                      [Evidence dir] [Reports dir] [Secret key] [Initial admin file, deleted after use]
```

External content (events, prompts, tool output) is data, never instruction. The guardrail and MCP policy run before an AI call record is accepted. No code path executes a shell command from a rule, playbook, event, or agent message.

## 6. Security controls in code

- Middleware sets CSP (no inline scripts), `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store`, and HSTS only when TLS is configured.
- CSRF: state-changing `/api/*` requests with a session must send `X-CSRF-Token` equal to the session's CSRF value. Ingest and agent enrolment use keys and are exempt.
- Session cookie: httpOnly, SameSite=Strict, Secure when TLS is set, 12-hour fixed lifetime by default. Activity updates the current session timestamp without extending the token.
- Passwords: Argon2id (t=3, m=65536, p=2). Five failures lock an account for 15 minutes. Weak passwords are refused with specific reasons.
- Login rate limit: 10 attempts per 5 minutes per IP.
- Tenant isolation: every route uses the resolved tenant from the session (or an explicit, audited super-admin header switch).
- Audit: each record hashes `prev_hash + canonical payload`; verification recomputes the chain.
- Secrets: the application key lives in `data/secret.key` (0600). Secrets never appear in logs; `redact()` masks common patterns.

## 7. Failure behaviour

- A malformed rule is skipped at load and cannot stop ingestion; detection errors are counted in metrics.
- A failing collector in the agent is skipped; the agent keeps running and keeps its buffer.
- A failed enrichment returns "unknown" context; the event is still stored.
- A report for an empty tenant says "no records" instead of implying success.
- Update channel absent → status "unconfigured" with the manual procedure.

## 8. Production topology path

| Topology | Current status | Path |
|---|---|---|
| Single node | Supported | This repository |
| Split node | Not built | PostgreSQL + ClickHouse + NATS proposed |
| High availability | Not built | Replicated control plane and stores proposed |
| Kubernetes / Helm | Not built | No release scheduled |
| Air-gapped | Bundle script provided | `deploy/make_offline_bundle.sh` + `install.sh --offline` |
| MSSP | Tenant model + explicit context switch | Validate delegation and reporting scope per tenant |

## 9. Resource profiles

- **Minimal** (4 CPU, 8 GB RAM, 50 GB disk): single process, SQLite, default retention 90 days.
- **Standard** (8 CPU, 16 GB RAM, 200 GB): same SQLite process. Measure throughput and disk usage before extending retention.
- **Performance** (16+ CPU, 32+ GB, optional GPU): additional capacity for local models. The event store remains SQLite.

The installer selects a profile from detected resources and prints why. Profile values are recorded in tenant settings and shown in the console.
