<!--
API documentation (internal).

Purpose:
- Lists key endpoints, request/response shapes, and auth requirements.
- Helps keep frontend/backend aligned and avoids guesswork.
-->

# Vemirix API Reference

Base URL: `https://your-api.onrender.com/api/v1`

All protected endpoints require:
```
Authorization: Bearer <access_token>
```

---

## Auth

### `POST /auth/register`
Register with email + password. Creates a personal workspace automatically.

**Body:**
```json
{ "email": "user@example.com", "password": "SecurePass1!", "display_name": "Alice" }
```
**Response `201`:**
```json
{ "id": "uuid", "email": "user@example.com", "display_name": "Alice" }
```

---

### `POST /auth/login`
**Body:**
```json
{ "email": "user@example.com", "password": "SecurePass1!" }
```
**Response `200`:**
```json
{ "access_token": "...", "refresh_token": "...", "token_type": "bearer" }
```

---

### `POST /auth/refresh`
Exchange a refresh token for a new access token.

**Body:**
```json
{ "refresh_token": "..." }
```
**Response `200`:** same shape as login.

---

### `GET /auth/github/authorize`
Redirects to GitHub OAuth consent page.

### `GET /auth/github/callback?code=...`
Handles GitHub OAuth callback. Returns token pair.

### `POST /auth/logout`
Invalidates the refresh token (requires auth).

---

## Users

### `GET /users/me`
Returns the current authenticated user.

**Response `200`:**
```json
{ "id": "uuid", "email": "...", "display_name": "...", "avatar_url": null }
```

### `PATCH /users/me`
Update display name or avatar.

**Body (all optional):**
```json
{ "display_name": "New Name", "avatar_url": "https://..." }
```

---

## GitHub

### `GET /github/repos`
Lists all GitHub repos accessible to the authenticated user.
Requires GitHub OAuth connection.

**Response `200`:** array of GitHub repo objects.

---

## Workspaces

### `GET /workspaces`
List all workspaces the user is a member of.

### `GET /workspaces/{workspace_id}`
Get a single workspace.

### `GET /workspaces/{workspace_id}/members`
List workspace members and their roles.

### `POST /workspaces/{workspace_id}/members`
Invite a member by email.

**Body:**
```json
{ "email": "user@example.com", "role": "member" }
```
Roles: `owner` | `admin` | `member`

### `PATCH /workspaces/{workspace_id}/members/{user_id}`
Update a member's role (owner/admin only).

---

## Repos

### `GET /workspaces/{workspace_id}/repos`
List all repos attached to this workspace.

### `POST /workspaces/{workspace_id}/repos`
Attach a GitHub repo to the workspace.

**Body:**
```json
{
  "github_repo_id": 12345678,
  "owner": "octocat",
  "name": "hello-world",
  "full_name": "octocat/hello-world",
  "private": false,
  "default_branch": "main"
}
```
**Response `201`:** repo object.

### `GET /workspaces/{workspace_id}/repos/{repo_id}`
Get a single attached repo.

### `DELETE /workspaces/{workspace_id}/repos/{repo_id}`
Detach a repo from the workspace (does not delete scans).

### `GET /workspaces/{workspace_id}/repos/{repo_id}/scans`
Get scan history for a repo.

---

## Scans

### `POST /scans`
Create and enqueue a new scan job.

**Body:**
```json
{ "repo_id": "uuid", "mode": "safe" }
```
Modes: `safe` (default) | `aggressive` (future)

**Response `202`:** scan job object with `status: "pending"`.

### `GET /scans/{scan_id}`
Poll scan status.

**Response `200`:**
```json
{
  "id": "uuid",
  "repo_id": "uuid",
  "status": "completed",
  "mode": "safe",
  "risk_score": 72,
  "findings_count": 5,
  "critical_count": 1,
  "high_count": 2,
  "commit_hash": "abc1234",
  "branch": "main",
  "started_at": "2024-01-01T12:00:00Z",
  "finished_at": "2024-01-01T12:03:12Z",
  "error_message": null,
  "created_at": "2024-01-01T11:59:50Z"
}
```

Statuses: `pending` → `running` → `completed` | `failed` | `cancelled`

### `POST /scans/{scan_id}/cancel`
Cancel a pending or running scan.

### `GET /scans/{scan_id}/findings`
Get all findings for a completed scan.

**Response `200`:** array of finding objects:
```json
[
  {
    "id": "uuid",
    "category": "secrets",
    "severity": "critical",
    "confidence": 0.97,
    "title": "Hardcoded API Key Detected",
    "description": "...",
    "file_path": "config.py",
    "line_start": 12,
    "line_end": 12,
    "evidence": "[REDACTED]",
    "remediation": "Move to environment variable.",
    "cve_id": null,
    "cvss_score": null,
    "ai_explanation": "...",
    "ai_fix_step": "...",
    "fingerprint": "a1b2c3d4e5f60001"
  }
]
```

Severity values: `critical` | `high` | `medium` | `low` | `info`
Categories: `secrets` | `deps` | `sast`

### `GET /scans/{scan_id}/report`
Download the PDF security report.

- **S3 backend:** returns `302` redirect to a presigned URL (valid 1 hour).
- **Local backend:** returns the PDF file directly.

---

## Usage

### `GET /workspaces/{workspace_id}/usage`
Get AI token usage summary for the workspace (owner/admin only).

**Response `200`:**
```json
{
  "total_prompt_tokens": 45000,
  "total_completion_tokens": 12000,
  "total_cost_usd": 0.42,
  "by_provider": { "openai": { ... }, "anthropic": { ... } },
  "by_task": { "explain_finding": { ... }, "executive_summary": { ... } }
}
```

---

## Health

### `GET /health`
No auth required.

**Response `200`:**
```json
{ "status": "ok", "version": "0.1.0", "app": "Vemirix" }
```

---

## Error Responses

All errors follow this shape:
```json
{ "detail": "Human-readable error message" }
```

| HTTP Status | Meaning |
|---|---|
| `400` | Validation error |
| `401` | Missing or invalid token |
| `403` | Forbidden (insufficient role) |
| `404` | Resource not found |
| `409` | Conflict (e.g. duplicate email) |
| `429` | Rate limit exceeded |
| `500` | Internal server error |
