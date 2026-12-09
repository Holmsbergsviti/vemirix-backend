# Vemirix for AI agents

AI agents (Claude Code, Cursor, any MCP client), CI jobs and scripts can drive
Vemirix with a **workspace API key**: list repositories, start a scan, wait for
it, read the findings, then fix the code.

Two surfaces, same operations, same key:

| Surface | Use it from | Where |
|---|---|---|
| **MCP server** | AI agents | `POST https://<api-host>/mcp` (Streamable HTTP, stateless) |
| **Agent REST API** | CI, scripts, custom agents | `https://<api-host>/api/v1/agent/*` |

Both call `app/services/agent_service.py`; the MCP tools are defined in
`app/mcp/tools.py`.

---

## 1. Create an API key

In the app: **Agents → API keys → New key**. Or with a session token:

```http
POST /api/v1/workspaces/{workspace_id}/api-keys
{ "name": "claude-code", "scopes": ["read", "scan"], "expires_in_days": 90 }
```

The response carries `key` (`vmx_...`). It is shown **once**; only a hash is stored.

| Scope | Allows |
|---|---|
| `read` | list repositories, scans, findings, summaries, PDF reports |
| `scan` | start and cancel scans |
| `triage` | dismiss findings (false positive / accepted risk) and restore them |

Rules a key always follows:

- It acts **as the person who made it**, in **one workspace**. It can never do
  more than that person can, and it stops working if they leave the workspace.
- It works **only** on `/api/v1/agent/*` and `/mcp`. It cannot manage members,
  attach repositories, or create more keys.
- `expires_in_days`: 1-365, or `null` for no expiry (default 90). Revoke any time
  with `DELETE /api/v1/workspaces/{workspace_id}/api-keys/{key_id}`.
- Members see and revoke their own keys; owners and admins see and revoke everyone's.

Send it as `Authorization: Bearer vmx_...` (or `X-API-Key: vmx_...`).

---

## 2. Connect an agent (MCP)

**claude.ai, Claude Desktop and other connector UIs: sign in, no key**

Add a custom connector with the URL `https://<api-host>/mcp` and nothing else.
The client finds the sign-in from the server, opens Vemirix in a browser, and
the person picks a workspace and what the connection may do (read, scan,
triage). The connection then appears under **Agents → API keys** with the
client's name and a *connector* tag; revoking it there disconnects it.

What the server implements (MCP authorization spec, OAuth 2.1):

| | |
|---|---|
| `401` on `/mcp` | `WWW-Authenticate: Bearer resource_metadata=".../.well-known/oauth-protected-resource/mcp"` (`error="invalid_token"` for a bad or expired token) |
| `GET /.well-known/oauth-protected-resource[/mcp]` | RFC 9728: resource `https://<api-host>/mcp`, authorization server `https://<api-host>` |
| `GET /.well-known/oauth-authorization-server` | RFC 8414 metadata |
| `POST /oauth/register` | Dynamic Client Registration (RFC 7591). Public clients only (`token_endpoint_auth_method: none`). Redirect URIs: https, http on localhost, or an app scheme (`cursor://...`) |
| `GET /oauth/authorize` | `response_type=code`, PKCE `S256` required, `resource` (RFC 8707) checked. Sends the browser to the app's `/app/connect` consent page |
| `POST /oauth/token` | `authorization_code` (PKCE verified) and `refresh_token`. Access tokens `vmo_...` last 1 h; refresh tokens `vmr_...` last 90 days and rotate on every use |

Safety rules: a replayed code or a reused refresh token revokes the connection;
the person can narrow the scopes the client asked for but never widen them;
reconnecting the same client to the same workspace replaces the old
connection. A connection is an API key in every other way: same workspace
confinement, scopes, rate limit and revocation. `APP_BASE_URL` must be the
API's public URL, since it is the OAuth issuer. Verified with the official MCP
Python SDK (2.3) client: discovery, registration, consent, code exchange and
tool calls.

**Claude Code**

```bash
claude mcp add --transport http vemirix https://<api-host>/mcp \
  --header "Authorization: Bearer vmx_..."
```

**Cursor / other clients with remote MCP** (`mcp.json`):

```json
{
  "mcpServers": {
    "vemirix": {
      "url": "https://<api-host>/mcp",
      "headers": { "Authorization": "Bearer vmx_..." }
    }
  }
}
```

**Clients that only run local servers** and cannot use a connector use
the standard-library bridge in `scripts/mcp_stdio_bridge.py`:

```json
{
  "mcpServers": {
    "vemirix": {
      "command": "python3",
      "args": ["/path/to/mcp_stdio_bridge.py"],
      "env": {
        "VEMIRIX_MCP_URL": "https://<api-host>/mcp",
        "VEMIRIX_API_KEY": "vmx_..."
      }
    }
  }
}
```

### Tools

| Tool | Scope | What it does |
|---|---|---|
| `whoami` | - | Workspace, person and scopes of this key |
| `list_repos` | read | Connected repositories (`owner/name`, id, default branch) |
| `list_scan_modes` | - | quick / standard / deep / pr / live, and which are available |
| `start_scan` | scan | Queue a scan of `repo` (`owner/name` or id), optional `mode`, `branch`, `base_ref` |
| `get_scan` | read | Status, risk score, counts; `wait_seconds` (≤25) long-polls until `done` |
| `list_scans` | read | Recent scans, optionally for one repo |
| `cancel_scan` | scan | Cancel a queued or running scan |
| `get_scan_summary` | read | Counts by category, ten worst findings, AI summary + fix plan |
| `get_architecture` | read | The scan's architecture map: services, entry points, outside systems, components with most findings; with `file_path`, what reaches that file |
| `list_findings` | read | Severity-sorted, filterable (`min_severity`, `category`, `file_path`), paginated |
| `get_finding` | read | One finding in full: evidence, remediation, CVE, AI triage verdict |
| `dismiss_finding` | triage | Dismiss as `false_positive` or `accepted_risk`, with a `reason` (≥10 chars); carries to later scans |
| `restore_finding` | triage | Count a dismissed finding again, whoever dismissed it |

`tools/list` only offers the tools the key's scopes allow.

A dismissal works exactly like one made in the app: the finding leaves the
score, and the same finding (category, title, file) is dismissed in later scans
of the repository. Its shown reason reads "Dismissed as a false positive by
<person> via API key '<name>': <reason>", so people can review what an agent
dismissed (Repository → Dismissals) and undo it. Give a key `triage` only if
you want the agent to make that call.

Example prompt once connected:

> Scan acme/web-app with Vemirix, wait for it, then fix every critical and high
> finding in this checkout and tell me what you changed.

### Protocol notes

- Stateless Streamable HTTP: no `Mcp-Session-Id`, no SSE stream (`GET /mcp` is
  405). Every POST carries the key. Responses are `application/json`.
- Protocol versions: 2025-11-25, 2025-06-18, 2025-03-26, 2024-11-05.
- Tool failures (not found, missing scope, plan limits) come back as tool
  results with `isError: true` and text `"<error_code>: <message>"`, so the
  model can read and recover. Unknown tools are JSON-RPC error `-32602`.
- Finding text comes from the scanned repository and may contain
  attacker-controlled strings. The server's `instructions` tell the model to
  treat it as data.

---

## 3. Agent REST API

All under `/api/v1/agent`, all with the API key.

| Method | Path | Scope | Notes |
|---|---|---|---|
| GET | `/whoami` | - | |
| GET | `/repos` | read | |
| GET | `/scan-modes` | - | |
| POST | `/scans` | scan | `{ "repo": "owner/name", "mode": "standard", "branch": null, "base_ref": null }` → 202 |
| GET | `/scans?repo=&limit=20` | read | newest first |
| GET | `/scans/{id}?wait_seconds=0` | read | long-poll up to 25 s |
| POST | `/scans/{id}/cancel` | scan | |
| GET | `/scans/{id}/summary` | read | |
| GET | `/scans/{id}/architecture?file_path=&line=` | read | 404 when the scan has no map |
| GET | `/scans/{id}/findings` | read | `min_severity`, `category`, `file_path`, `include_suppressed`, `detail`, `limit` (≤100), `offset` |
| GET | `/findings/{id}` | read | |
| POST | `/findings/{id}/dismiss` | triage | `{ "kind": "false_positive" \| "accepted_risk", "reason": "..." }` (reason ≥10 chars); returns the finding and the rescored scan |
| DELETE | `/findings/{id}/dismiss` | triage | restore |
| GET | `/scans/{id}/report` | read | PDF |

Every scan in a response has `done` (true once succeeded, failed or cancelled)
and `web_url` (the scan in the Vemirix app). Scans an API key started carry its
`api_key_id`. Errors use the normal shape: `{"error": "<code>", "message": "..."}`
with 401 (bad key), 403 (missing scope), 404 (not in this workspace), 402 (plan
limit), 422 (invalid), 429 (too many scans running, or the key's rate limit).

### Rate limit

Each key may make `AGENT_RATE_LIMIT_PER_MINUTE` requests a minute (default
120, bursts up to the same number), shared between the REST API and `/mcp`.
Each call in an MCP batch counts. Over the limit the answer is 429
`rate_limit_exceeded` with a `Retry-After` header and
`detail.retry_after_seconds`. A long-polling `get_scan(wait_seconds=25)` is one
request, so waiting on a scan never runs into it.

### CI example

```bash
API=https://<api-host>/api/v1/agent
H="Authorization: Bearer $VEMIRIX_API_KEY"

scan=$(curl -sf -X POST "$API/scans" -H "$H" -H 'Content-Type: application/json' \
  -d "{\"repo\":\"$GITHUB_REPOSITORY\",\"mode\":\"pr\",\"branch\":\"$GITHUB_HEAD_REF\"}" | jq -r .id)

until [ "$(curl -sf "$API/scans/$scan?wait_seconds=25" -H "$H" | jq -r .done)" = true ]; do :; done

critical=$(curl -sf "$API/scans/$scan/findings?min_severity=high&limit=1" -H "$H" | jq .total)
[ "$critical" -eq 0 ] || { echo "$critical high/critical findings"; exit 1; }
```

The full schema is in the API's OpenAPI document at `/openapi.json`, tag `agent`.
