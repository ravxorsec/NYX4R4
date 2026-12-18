# ADR 0002 — Technology stack choices

- **Status:** Accepted
- **Date:** 2026-12-15

## Context

Over one hundred components were listed in the build prompt. A small team must operate the result, and the platform must run on modest hardware and in air-gapped networks. We chose the smallest stack that delivers the core workflows, and recorded the production path separately.

## Decisions

| Area | Chosen for 0.1.0 | Why | Operational cost | Production path |
|---|---|---|---|---|
| Backend language | Python 3.11+ (FastAPI, Uvicorn) | Fast delivery, readable code, strong test tooling, no compile step | Lower throughput per core than Go | Python workers stay; hot ingest path can move to Go later |
| Metadata and events store | SQLite (WAL mode) | Zero-ops, single file backup, fits a single administrator | Single writer, no HA, no row-level security | PostgreSQL (metadata) + ClickHouse (events), same logical schema |
| Messaging | In-process bounded queue with 429 backpressure | No broker to run on a modest server | No durability across crash for in-flight events; SQLite commits are the durability point | NATS JetStream; Redpanda/Kafka for clusters |
| Cache / sessions | SQLite sessions table | Simple, survives restart, revocable | DB write per request | Valkey |
| Frontend | Static SPA (HTML, CSS, vanilla JS), no build step | No Node toolchain, tiny attack surface, strict CSP with no inline scripts | Hand-written code, no component library | Same, or a typed framework if team grows |
| Endpoint agent | Python 3 standard library, single file | Works anywhere Python exists, easy to audit | Polling collectors; no kernel-level visibility | Go agent with eBPF/ETW collectors, mTLS, packages |
| Policy and rule formats | YAML (Sigma subset, playbook DSL) | Human reviewable, versionable, portable | Parser must be maintained and tested | Same; optional OCSF export |
| Search | SQL `json_extract` + LIKE with a safe query language | Good enough for a single node | Not full-text at scale | OpenSearch optional |
| Auth | Argon2id, TOTP, signed session cookies, CSRF tokens | No external identity provider needed; optional OIDC/SAML later | MFA recovery is manual | OIDC/SAML added; same local fallback |
| Reports | Server-side Markdown, HTML, JSON, CSV | Auditable, diffable, no binary dependencies | No PDF in 0.1.0; print HTML to PDF | PDF via a sandboxed renderer |
| Packaging | `install.sh` + systemd, Dockerfile, Compose | One command on Linux | Docker needs socket rights; installer needs root | Helm chart |
| Signing / updates | Manual verified bundle; channel status in console | Honest about current state | Operator carries the update procedure | Sigstore/cosign signed manifests with health-checked rollout |

## Rejected options

- **Kubernetes-first:** too heavy for the stated minimal profile and small teams.
- **Kafka/ClickHouse in the minimal profile:** memory and operational cost exceed the 8 GB target.
- **Tailwind/React build in 0.1.0:** adds a Node toolchain for a console that the team can ship as static assets. Revisit when the UI grows.
- **Blockchain for audit:** a hash chain in the database provides tamper evidence without the cost.
- **Opaque ML scoring:** every score and verdict must be explainable. Statistical baselines come later with explanations.

## Consequences

- Performance claims are limited to what was measured. No load test ran in this build, so no throughput or latency claim is made.
- Migrating to PostgreSQL/ClickHouse is a deliberate 0.2 project with migrations, not a rewrite.
