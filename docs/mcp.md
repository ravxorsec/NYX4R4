# AI agent access with MCP

NYXARA runs an **MCP (Model Context Protocol) server**. AI agents that speak MCP
can read alerts, statistics, and rules, ask for an alert explanation, and import
captured tool output. Agents cannot run actions and cannot execute security
tools.

The existing AI/MCP view (registry, allowlist, guardrail) is the policy layer.
The MCP server is the call-time layer: every call is authenticated, scope-checked,
rate limited, recorded in `ai_calls`, and appended to the hash-chained audit log.

## 1. Protocol and transport

- Transport: **Streamable HTTP**, one JSON-RPC 2.0 message per request.
- Endpoint: `POST /mcp` (same host and port as the console).
- Protocol revision: `2025-06-18`. Older revisions `2025-03-26` and `2024-11-05`
  are accepted. An unknown revision gets `2025-06-18`.
- Authentication: `Authorization: Bearer nyx_...` or `X-API-Key: nyx_...`.
- `GET /mcp` with a key returns the server description (tools, protocols).
- `GET /api/mcp/info`, `GET /api/mcp/calls`, `POST /api/mcp/token`, and
  `GET /api/mcp/tokens` are console routes for signed-in users.

Batch requests are rejected with `-32600`. Notifications (no `id`) get HTTP 202
with an empty body.

## 2. Scopes

| Scope | Allows |
|---|---|
| `mcp:read` | List and read tools |
| `mcp:write` | Also `nyx4r4_import_artifact` |

A key without `mcp:read` or `mcp:write` is refused with HTTP 403 and JSON-RPC
`-32003`. Keys are stored as SHA-256 hashes and can be revoked in Settings →
API keys or via `DELETE /api/api-keys/{id}`.

## 3. Tools

| Tool | Scope | What it does |
|---|---|---|
| `nyx4r4_health` | read | Version, profile, database, audit-chain probe, scheduler, TLS |
| `nyx4r4_stats` | read | Event, alert, case, asset, identity, and AI-call counters |
| `nyx4r4_search_alerts` | read | Search by text, status, severity; newest first; limit 1–100 |
| `nyx4r4_get_alert` | read | One alert with risk breakdown, entities, ATT&CK, linked events |
| `nyx4r4_list_rules` | read | Rules with level, status, ATT&CK; limit 1–200 |
| `nyx4r4_explain_alert` | read | Local AI explanation, or deterministic fallback |
| `nyx4r4_list_artifact_tools` | read | Supported tool-output parsers, the `auto` detector, and the single-tenant drop folder path when available |
| `nyx4r4_import_artifact` | write | Parse captured output in 31 formats. `tool` is optional and defaults to `auto` (detect the format) |

Every tool returns MCP `content` (text) and `structuredContent` (JSON). A tool
error sets `isError: true` and does not leak a stack trace.

`nyx4r4_import_artifact` detects the format when `tool` is omitted or `auto`.
The reply includes `tool`, `detected_tool`, `confidence`, `parsed`, `ingested`,
`alert_ids`, `notes`, and `executes_tools: false`. The [import guide](tool-integrations.md#choose-an-import-method) explains the shared event budget, retry behavior and single-tenant drop folder.

## 4. Create a token

Console: **AI & MCP → AI agent access (MCP)** → **New read-only token** or
**New read+write token**. The key is shown once.

Run this read-only example under the service account. On shared servers add `--tenant <id>` before the closing quote. To grant import access also include `--write`.

```bash
sudo -u nyx4r4 sh -c 'set -a; . /etc/nyx4r4.env; set +a; PYTHONPATH=/opt/nyx4r4/app/backend \
  /opt/nyx4r4/venv/bin/python -m nyx4r4 mcp-token --name my-agent'
```

`./install.sh --mcp` saves a read-only credential in a protected file under `/root`.

API (admin session): `POST /api/mcp/token` with `{"name": "agent", "write": true}`.

## 5. Connect an agent

### HTTP client

Use `https://HOST:PORT/mcp` and send the key as a bearer token. Verify the certificate fingerprint with the operator before trusting a self-signed certificate. Use plain HTTP only for a local loopback development server.

### Desktop client over stdio

`agent/nyx4r4_mcp_stdio.py` is a standard-library bridge. It forwards each stdio
JSON-RPC line to `/mcp` and returns the reply. The generated template assumes the client runs on the server and can connect over loopback. It uses the service port and TLS mode. For the installer certificate it includes the public certificate path. For a private CA or another machine, set the trusted CA path and script path on the client and use an HTTPS name on the certificate. Never copy the private key. For a reverse proxy use its external HTTPS origin.

A default TLS install produces a configuration like this one. Replace the placeholder only in the client secret store.

```json
{
  "mcpServers": {
    "nyx4r4": {
      "command": "python3",
      "args": ["/opt/nyx4r4/app/agent/nyx4r4_mcp_stdio.py"],
      "env": {
        "NYX4R4_URL": "https://127.0.0.1:9999",
        "NYX4R4_CA_BUNDLE": "/var/lib/nyx4r4/certs/nyx4r4.crt",
        "NYX4R4_API_KEY": "nyx_..."
      }
    }
  }
}
```

Bridge environment: `NYX4R4_URL` (default `http://127.0.0.1:9999`),
`NYX4R4_API_KEY` (required), `NYX4R4_CA_BUNDLE` (optional CA file for TLS). The bridge verifies certificates, rejects redirects and requires HTTPS outside loopback. The old insecure flag has been removed.

Test the bridge:

```bash
NYX4R4_URL=http://127.0.0.1:9999 NYX4R4_API_KEY=nyx_... \
  python3 agent/nyx4r4_mcp_stdio.py --check
```

For HTTPS with the installer's self-signed certificate, use
`NYX4R4_CA_BUNDLE=/var/lib/nyx4r4/certs/nyx4r4.crt`.

## 6. Audit and limits

- A tool call that reaches its handler writes an `ai_calls` row with `mcp_server = ravxor-nyx4r4`
  and one audit event `mcp.tool.call`.
- Token creation and its `mcp.token.create` audit event commit together.
- Requests are rate limited by the same limiter as ingest.
- The complete request must fit in 2,100,000 bytes, including JSON escaping. Use valid Unicode, finite numbers and at most 32 levels of nesting. The artifact tool accepts up to 2,000,000 UTF-8 bytes and returns at most 500 parsed events. It never runs a command.
- Prompts and outputs are not sent to a model by MCP itself. Only
  `nyx4r4_explain_alert` calls the configured local AI runtime, with fallback.
- MCP registration for third-party servers (`/api/ai/mcp`) is a policy record.
  NYXARA does not proxy third-party MCP servers in this version.

## 7. Limitations

- No OAuth 2.1 / resource-indicator flow. MCP 2025-06-18 defines OAuth for
  remote servers; this build uses hashed API keys instead. Use TLS and a
  reverse proxy for non-loopback use.
- No server-initiated SSE stream on `GET /mcp` (returns the server description).
- No MCP resources or prompts (empty lists).
- The stdio bridge was tested against this server with a local Python client;
  it was not tested inside a specific desktop application.
