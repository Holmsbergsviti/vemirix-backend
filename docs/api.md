<!--
API documentation (internal).

Purpose:
- Lists key endpoints, request/response shapes, and auth requirements.
- Helps keep frontend/backend aligned and avoids guesswork.

IMPORTANT: this file is the contract the web frontend is built against
(vemirix-frontend/src/lib/api/types.ts mirrors it). If you change a response
shape, change it here in the same commit — a drifted doc is worse than none,
because the client is written from it.

Last verified against the code: 12.09.2026.
-->

# Vemirix API Reference

Base URL: `https://your-api.onrender.com/api/v1`

All protected endpoints require:
```
Authorization: Bearer <access_token>
```

Access tokens expire after 30 minutes; refresh tokens after 30 days.

---

## Auth

Register, login and the GitHub callback all return the **same** `AuthResponse`
envelope — the user object comes with the tokens, so a client does not need a
follow-up `/users/me` call on sign-in.

```json
{
  "user": {
    "id": "uuid",
    "email": "user@example.com",
    "display_name": "Alice",
    "avatar_url": null
  },
  "tokens": {
    "access_token": "...",
    "refresh_token": "...",
    "token_type": "bearer"
  },
  "is_new": false
}
```

### `POST /auth/register`
Register with email + password. Creates a personal workspace automatically.

**Body:**
```json
{ "email": "user@example.com", "password": "SecurePass1!", "display_name": "Alice" }
```
`password` is 8–128 characters. `display_name` is optional, max 200 characters.

**Response `201`:** `AuthResponse` with `is_new: true`. The caller is signed in.

---

### `POST /auth/login`
**Body:**
```json
{ "email": "user@example.com", "password": "SecurePass1!" }
```
**Response `200`:** `AuthResponse`.

---

### `POST /auth/refresh`
Exchange a refresh token for a new pair.

**Body:**
```json
{ "refresh_token": "..." }
```
**Response `200`:** a bare token pair — **not** an `AuthResponse`:
```json
{ "access_token": "...", "refresh_token": "...", "token_type": "bearer" }
```

---

### `GET /auth/github/authorize`
Returns the GitHub consent URL as **JSON**. It does not redirect — the caller is
a fetch from the browser app, so a 302 would be followed by fetch and the user
would never see the consent screen. The client navigates to `url` itself.

**Response `200`:**
```json
{ "url": "https://github.com/login/oauth/authorize?...", "state": "..." }
```

`state` is a signed, short-lived token (10 minutes). Keep it — the callback
below requires it back.

> The `redirect_uri` embedded in `url` points at the **frontend**
> (`{FRONTEND_URL}/auth/github/callback`), not at this API. GitHub redirects a
> browser; this API answers with JSON. The frontend receives the `code` and
> posts it here.

### `GET /auth/github/callback?code=...&state=...`
Completes the handshake. **Both parameters are required.**

`state` must be the value returned by `/auth/github/authorize`. It is verified
for signature and expiry; a missing, forged or stale state returns `401`.

> Why it is mandatory: without state verification an attacker can obtain a valid
> GitHub code for their **own** account and induce a victim's browser to visit
> the callback with it, binding the victim's Vemirix session to the attacker's
> GitHub identity — and with it, to the attacker's repositories.
>
> Each state works once: a second callback with the same state returns `401`
> ("already used"). The browser app must also compare the state with the one it
> stored when the sign-in began, since a signed state alone does not prove the
> sign-in started in this browser.

**Response `200`:** `AuthResponse`, with `is_new: true` on first sign-in.

---

### `POST /auth/logout`
Signs out **this session**: the access token sent and its refresh token
(including tokens refreshed from it) are refused from now on, with `401`.
Other devices stay signed in. **Response `204`.**

### `POST /auth/logout-all`
Signs out **every session** of the account, this one included: every token
issued before now is refused. **Response `204`.**

---

## Users

### `GET /users/me`
**Response `200`:**
```json
{ "id": "uuid", "email": "...", "display_name": "...", "avatar_url": null }
```
`email`, `display_name` and `avatar_url` are all nullable — a GitHub account
with a private email address has no email on record.

### `PATCH /users/me`
**Body (all optional):**
```json
{ "display_name": "New Name", "avatar_url": "https://..." }
```

---

## GitHub

### `GET /github/repos?page=1&per_page=50`
Lists GitHub repos accessible to the authenticated user. Requires a connected
GitHub identity. An expiring GitHub token (GitHub App user tokens last eight
hours) is renewed first with the stored refresh token.

Returns `403` with `"error": "github_reauth_required"` when there is no
GitHub identity, or its grant has expired, been revoked, or cannot be renewed.
The Vemirix session is still valid in that case, so this is deliberately not
`401`: the client should offer "Sign in with GitHub", not sign the user out.
The branch listing (`GET /workspaces/{id}/repos/{id}/branches`) uses the same
error.

**Response `200`:** array of
```json
{
  "id": 12345678,
  "name": "hello-world",
  "full_name": "octocat/hello-world",
  "private": false,
  "default_branch": "main",
  "description": "...",
  "clone_url": "https://github.com/octocat/hello-world.git",
  "updated_at": "2026-01-01T12:00:00Z"
}
```

> There is **no nested `owner` object**. The owner login is the first segment of
> `full_name`.

### `GET /github/app`
Whether automatic pull request checks are set up on this server:
`{"enabled": true, "install_url": "https://github.com/apps/<slug>/installations/new"}`
(`install_url` is null when disabled). Also `fix_enabled` and
`fix_unavailable_reason`: whether "Fix with AI" can run here, and if not, why.

### `POST /github/webhook`
GitHub App webhook deliveries. No user auth: the body must carry a valid
`X-Hub-Signature-256` for `GITHUB_APP_WEBHOOK_SECRET`, else `401`. `404` when the
App is not configured. Handles `pull_request` (opened, synchronize, reopened,
ready_for_review), `check_run` / `check_suite` `rerequested`, and the App being
uninstalled (PR checks switch off). Returns `202 {"result": "..."}`.

---

## Workspaces

### `GET /workspaces`
List all workspaces the user is a member of.

**Response `200`:** array of
```json
{ "id": "uuid", "name": "Personal", "slug": "personal", "type": "personal", "role": "owner" }
```
`type`: `personal` | `org`. `role`: `owner` | `admin` | `member`, nullable.

### `GET /workspaces/{workspace_id}`
Get a single workspace. Same shape.

### `GET /workspaces/{workspace_id}/members`
**Response `200`:** array of
```json
{ "user_id": "uuid", "email": "user@example.com", "display_name": "Alice", "role": "member" }
```
No avatar is returned here. `email` and `display_name` are nullable.

### `POST /workspaces/{workspace_id}/members`
Invite a member by email.

**Body:**
```json
{ "user_email": "user@example.com", "role": "member" }
```
> The field is `user_email`, not `email`. `role` must be `admin` or `member` —
> `owner` cannot be granted through this endpoint.

### `PATCH /workspaces/{workspace_id}/members/{user_id}`
Update a member's role (owner/admin only).

**Body:** `{ "role": "admin" }` — again, `admin` or `member` only.

### `GET /workspaces/{workspace_id}/trends?days=90`
Daily risk trend across the workspace, oldest day first, ending today (UTC).
`days` is 1–365, default 90.

Each repository contributes its most recent **succeeded** scan finished by the
end of that day; failed and cancelled scans never move the line. Counts are the
sums of those scans' severity counts.

**Response `200`:** array of:
```json
{
  "date": "2026-10-14",
  "repos_scanned": 3,
  "critical": 1,
  "high": 4,
  "medium": 12,
  "low": 7,
  "total": 24,
  "max_risk": 81,
  "score_version": 2
}
```

> `max_risk` is null when that day's scans were scored by different formulas
> (or none had a score), so a chart never joins two scales. Read progress from
> the counts: the score saturates by design (see `app/ai/risk_score.py`).

### `GET /workspaces/{workspace_id}/activity`
Who did what in the workspace, newest first. **Owners and admins only**
(403 for members, 404 outside the workspace). Kept for 365 days.

Query: `limit` (1–200, default 50), `before` (the previous page's
`next_cursor`), `category` (`auth | member | repo | scan | finding | settings`),
`actor_id`, `since`, `until` (ISO 8601).

**Response `200`:**
```json
{
  "events": [{
    "id": "…",
    "at": "2026-12-22T10:15:03+00:00",
    "action": "finding.dismissed",
    "category": "finding",
    "summary": "dismissed \"SQL injection\" as an accepted risk",
    "actor": {"kind": "user", "id": "…", "name": "Dana"},
    "target": {"type": "finding", "id": "…", "name": "SQL injection"},
    "details": {"kind": "accepted_risk", "repo": "acme/api", "file": "app/db.py"}
  }],
  "next_cursor": "…"
}
```
`actor.kind` is `user`, `api_key` (an API key or AI connector acting as the
user in `id`) or `system` (scheduled scans, GitHub pull request checks).
Events never hold secrets: a webhook is logged by host only.

### `GET /workspaces/{workspace_id}/activity/export?format=csv`
The same events (same filters) as a download, `csv` or `json`, newest first,
up to 50,000 rows; `X-Vemirix-Truncated: true` when there were more. CSV cells
that would start a spreadsheet formula are prefixed with `'`. The export is
itself logged (`activity.exported`).

---

## Repos

### `GET /workspaces/{workspace_id}/repos`
List all repos attached to this workspace, in the workspace's own order:
pinned first, then the saved drag-and-drop order, then the rest by name.

**Response `200`:** array of
```json
{
  "id": "uuid",
  "workspace_id": "uuid",
  "github_repo_id": 12345678,
  "full_name": "octocat/hello-world",
  "owner": "octocat",
  "name": "hello-world",
  "is_private": false,
  "default_branch": "main",
  "description": "...",
  "deployed_url": null,
  "pinned": false,
  "position": 0,
  "group": "Payments",
  "latest_scan": {
    "id": "uuid", "risk_score": 42, "score_version": 3,
    "findings_count": 7, "critical_count": 0, "high_count": 2,
    "medium_count": 4, "low_count": 1, "branch": "main",
    "created_at": "...", "finished_at": "..."
  },
  "scanning": false,
  "trend": [61, 55, 42],
  "scan_schedule": "off"
}
```

> Things clients get wrong here:
> - the response field is **`is_private`**, while the attach request below sends
>   **`private`**;
> - `trend` is the risk of the last (up to 8) finished scans, oldest first, only
>   those scored by the same formula as `latest_scan`;
> - `latest_scan` is the newest **succeeded** scan (null if none) and is only
>   filled on this list endpoint; single-repo responses carry `null`. Full
>   history comes from the scan-history endpoint below.

### `PATCH /workspaces/{workspace_id}/repos/{repo_id}`
Pin a repository or file it under a group. Leave a field out to keep it.

```json
{ "pinned": true, "group": "Payments" }
```
`"group": null` (or blank) ungroups. Group names are trimmed, at most 80
characters. Layout is shared by everyone in the workspace.

### `PATCH /workspaces/{workspace_id}/repos`
The same for several repositories at once, e.g. to rename a group or move a
selection into one: `{"repo_ids": ["...", "..."], "group": "Core"}`.
Returns the whole list in order. `404` if any id is not in this workspace.

### `PUT /workspaces/{workspace_id}/repos/{repo_id}/schedule`
`{"schedule": "off" | "daily" | "weekly"}`. Rescans the repository's default
branch automatically in standard mode (the worker checks every 15 minutes and
starts a scan once the last one is older than the interval). Scans run **as the
member who turned it on**, with their GitHub grant; if that member leaves the
workspace the schedule switches itself off. A busy repository or a plan limit
just skips that round. Returns the repo.

### `PUT /workspaces/{workspace_id}/repos/{repo_id}/pr-checks`
`{"mode": "off" | "report" | "critical" | "high" | "medium"}`. Scans every pull
request automatically (`pr` mode, PR head against its base) and posts a
**Vemirix** check run on its head commit. The mode is the lowest severity of a
*new* finding that fails the check; `report` never fails. A scan that cannot
finish posts `neutral`. Turning it on needs the GitHub App configured on the
server (`422` otherwise), write access to the repository on GitHub (`403`),
and the App installed on it (`422` with `detail.install_url`). Checks run as
the member who turned it on and switch off if they leave. Returns the repo;
`RepoOut.pr_checks` carries the mode.

PR-check scans carry `pr_number` (and `head_sha` on `GET /scans/{id}`), are
listed in scan history, and are left out of the repository's latest scan,
trend and "scanning" flag. They never block a scan started by hand.

### `PUT /workspaces/{workspace_id}/repos/order`
Save a drag-and-drop order: `{"repo_ids": ["c", "a", "b"]}`. Each listed
repository takes its index; any left out lose their place and sort after,
by name. Returns the whole list in its new order. `422` on duplicates.

### `POST /workspaces/{workspace_id}/repos`
Attach a GitHub repo to the workspace.

**Body:**
```json
{ "github_repo_id": 12345678 }
```
Only `github_repo_id` is used. The repository is looked up on GitHub with the
**caller's own** GitHub grant, and owner, name, visibility, default branch and
description are taken from GitHub. Other fields (`owner`, `name`, `full_name`,
`private`, ...) are still accepted for older clients and ignored.

Scans clone with any member's GitHub token, so this check is what stops a
member attaching a private repository only another member can read.

**Response `201`:** repo object (as above).
- `404` — the caller's GitHub account cannot see that repository.
- `403 github_reauth_required` — the caller has no working GitHub connection.
- `409` — already attached.

### `GET /workspaces/{workspace_id}/repos/{repo_id}`
Get a single attached repo.

### `DELETE /workspaces/{workspace_id}/repos/{repo_id}`
**Response `204`.** Detaches the repo; scans and reports are preserved.

### `GET /workspaces/{workspace_id}/repos/{repo_id}/scans`
Scan history for a repo, newest first.

**Response `200`:** array of a **reduced** scan shape:
```json
{
  "id": "uuid",
  "status": "succeeded",
  "risk_score": 72,
  "score_version": 2,
  "findings_count": 5,
  "critical_count": 1,
  "high_count": 2,
  "medium_count": 3,
  "low_count": 0,
  "commit_hash": "abc1234",
  "branch": "main",
  "created_at": "2026-01-01T11:59:50Z",
  "finished_at": "2026-01-01T12:01:12Z"
}
```

> This is **not** the same shape as `GET /scans/{id}`. It omits `repo_id`,
> `mode`, `started_at`, `error_message` and the info count. Fetch the scan by
> id when you need those. For a workspace-wide trend, use
> `GET /workspaces/{workspace_id}/trends` instead of stitching these together.

---

## Scans

### `POST /scans`
Create and enqueue a new scan job.

**Body:**
```json
{ "repo_id": "uuid", "mode": "standard", "branch": "main" }
```
Modes (`app/core/modes.py`):

| Mode | Runs | AI |
|---|---|---|
| `quick` | secrets + dependencies in the checkout (shallow clone) | no |
| `standard` (default) | every scanner: secrets, dependencies, static analysis, git history window, passive deployment check | no |
| `deep` | standard + triage agent, explanations, executive summary, fix plan | yes |
| `pr` | secrets + dependencies + static analysis on `branch`, keeping only the findings it introduces against `base_ref` | no |
| `live` | standard + active probing of the running site (DAST) | no |

`pr` mode takes an optional `base_ref` (the base branch to diff against;
defaults to the repository's default branch). The base branch is scanned the
same way and its findings are subtracted, so only what the branch introduces is
reported. `base_ref` must differ from `branch`, or the request is `422`; it is
ignored by the other modes. If the base cannot be cloned, the scan reports every
finding on the branch rather than hiding any.

`live` mode is standard plus *active* inspection of the deployed site: it sends
the running site real requests (method enumeration via `OPTIONS`, and one
harmless reflection marker), where every other scanner only reads. Because that
is different in kind, it runs under three locks: a server kill switch
(`LIVE_SCANS_ENABLED`, off by default), the repository must have a deployment
URL, and the host's ownership must be verified (as for the passive deployment
check). Every request it sends is written to the `web_scan_requests` audit log.
When the kill switch is off, `live` is `422`. See `docs/scanning.md` for what it
does and does not send.

`safe`, the old default, is accepted and stored as `standard`. Any other value
is `422`. `deep` is `422` when no AI provider is configured and `402
plan_limit_exceeded` when the plan has no AI budget (a local Ollama model is
exempt: it costs nothing per token).

### `GET /scans/modes`
The modes above, with whether each can run here. Use it to disable choices in
a UI rather than letting the create call fail.

```json
[
  { "mode": "quick", "label": "Quick", "description": "…", "available": true, "reason": null },
  { "mode": "deep", "label": "Deep", "description": "…", "available": false,
    "reason": "Deep scans need an AI provider, and none is configured on this server." }
]
```

**Response `202`:** full scan job with `status: "queued"`. If the job queue
cannot be reached the job comes back `status: "failed"` with an
`error_message`, rather than sitting queued forever.

Scan objects also carry `executive_summary`
(`{overview, top_risks[], immediate_actions[], positive_notes[]}`) and
`fix_plan` (`{summary, steps[{order, title, finding_titles[], action,
verification, priority}]}`), both null until the AI stage has written them.

**Admission control.** The request is checked against the workspace's plan
*before* anything is enqueued, so a refusal is immediate rather than a job that
fails minutes later:

- `429` — a scan is already running for this repository, or the workspace has
  reached its concurrent-scan limit.
- `402` — the repository exceeds the plan's size limit. `detail` carries
  `{repo_size_kb, limit_kb, plan}` so the client can show the actual numbers
  and offer an upgrade rather than a generic failure.

Repository size comes from the GitHub API at request time. If it cannot be
determined (GitHub unavailable, token revoked) the scan is **allowed** and the
reason logged — an availability problem upstream should not become an outage
here.

### `GET /scans/{scan_id}`
Poll scan status.

**Response `200`:**
```json
{
  "id": "uuid",
  "repo_id": "uuid",
  "status": "succeeded",
  "mode": "standard",
  "risk_score": 72,
  "score_version": 2,
  "findings_count": 5,
  "critical_count": 1,
  "high_count": 2,
  "medium_count": 1,
  "low_count": 1,
  "info_count": 0,
  "commit_hash": "abc1234",
  "branch": "main",
  "started_at": "2026-01-01T12:00:00Z",
  "finished_at": "2026-01-01T12:03:12Z",
  "error_message": null,
  "created_at": "2026-01-01T11:59:50Z"
}
```

**Statuses:** `queued` → `running` → `succeeded` | `failed` | `cancelled`

> The terminal success value is **`succeeded`**, and the initial value is
> **`queued`** (`app/models/scan_job.py :: ScanStatus`). Not `pending` /
> `completed`.

`risk_score` is null until the scan succeeds. The count fields are integers and
default to `0` — they are never null.

> **`score_version` says which formula produced `risk_score`. Only compare two
> scores when it matches.** It is `null` on scans run before 2026-09-20, and `2`
> after.
>
> Version 1 divided a weighted sum by a fixed ceiling of 40 and clipped, so
> every repository with two criticals — or five highs, or enough lint — scored
> exactly 100. Version 2 maps through a saturating curve and never clips, and
> weights severity far more heavily than volume. The same repository generally
> scores **lower** under v2; a history chart drawn across the boundary shows a
> cliff that looks like a security event and is not.
>
> Bands are unchanged: `>=80` Critical, `>=60` High, `>=40` Moderate, `>=20`
> Low, else Minimal. What moved is which repositories land in them. Calibration
> anchors are in `app/ai/risk_score.py` and asserted by
> `tests/test_risk_score.py`.

### `POST /scans/{scan_id}/cancel`
Cancel a queued or running scan. **Response `200`:** the updated scan job.

### `GET /scans/{scan_id}/findings`
Get all findings for a scan.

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
    "fingerprint": "a1b2c3d4e5f60001",
    "commit_sha": null
  }
]
```

`commit_sha` is set only for findings that exist in git history but not in the
current code (a credential committed and later removed). `file_path` and
`line_start` then refer to that commit. See `docs/scanning.md`, *Git history*.

Severity values: `critical` | `high` | `medium` | `low` | `info`
Categories: `secrets` | `dependencies` | `sast` | `configuration` | `auth` | `other`

> **`confidence` takes one of three values: `0.95`, `0.75` or `0.55`** — the
> scanner's own high / medium / low judgement. Before 2026-09-20 every finding
> in the product carried `0.80`: the mapping function existed but was never
> called, so the field was the dataclass default. A client that treated 0.80 as
> meaningful was reading a constant. Clients should render it as a three-level
> band, not a percentage.
>
> A finding whose severity was lowered because the credential looks
> non-production (a test path, a placeholder value, a `FAKE_` identifier) is
> capped at `low` and carries `0.55`, and its `description` ends with the reason.
> See [`docs/scanning.md`](scanning.md).

> **`evidence` is always masked**, in every category — not only `secrets`.

> **`cvss_score` is populated for dependency findings from 2026-09-20.** Before
> that it was always `null`: OSV returns the score as a CVSS vector string and
> the scanner called `float()` on it, so every dependency advisory also fell
> back to `severity: "medium"`. Historical dependency findings carry a severity
> that was never computed.

> The `Finding` model also has `suppressed` and `suppressed_reason` columns, but
> `FindingOut` does not currently return them. They surface when the finding
> lifecycle work lands (`ROADMAP.md`, v1.x).

### `GET /scans/{scan_id}/compare?against={scan_id}`
What changed since an earlier scan. The baseline is `against` (a finished scan
of the **same repository**) or, by default, the previous finished scan of the
same branch.

```json
{
  "scan": { "...": "ScanJob" }, "baseline": { "...": "ScanJob or null" },
  "new": [ { "...": "Finding" } ], "fixed": [ { "...": "Finding" } ],
  "unchanged": 12, "score_delta": -25
}
```
Findings are matched by `fingerprint`; dismissed findings count in neither
list. With no baseline every finding is `new`. `score_delta` is null without a
baseline, and only meaningful when both scans share a `score_version`.
`422` if either scan is unfinished or they are the same; `404` for a scan of
another repository.

### `POST /scans/{scan_id}/findings/{finding_id}/dismiss`
Dismiss a finding as `false_positive` (the scanner is wrong) or
`accepted_risk` (it is right and the team accepts it).

```json
{ "kind": "false_positive", "reason": "test fixture, not a real key" }
```

The finding is suppressed, the scan is rescored without it, and a dismissal is
stored for the repository: later scans dismiss findings with the same
category, title and file (line may differ) before scoring and AI triage.

**Response `200`:** `{ "finding": <finding>, "scan": <scan job, rescored> }`.

### `DELETE /scans/{scan_id}/findings/{finding_id}/dismiss`
Count the finding again (also one the AI triage agent dismissed) and remove
the repository dismissal. Same response shape.

### `PATCH /scans/{scan_id}/findings/{finding_id}/tracking`
Assign a finding to a workspace member and move it through the team workflow.
Leave a field out to keep it; `"assignee_id": null` unassigns.

```json
{ "status": "in_progress", "assignee_id": "<user id>" }
```

`status` is `open`, `in_progress` or `fixed`. Both are kept for the repository
(matched on category, title and file, like a dismissal), so the same finding in
later scans keeps them. A finding marked `fixed` that a later scan of the
default branch still reports goes back to `open` with `status_reopened: true`;
feature-branch scans and PR checks never reopen it. `422` when the assignee is
not a member of the workspace.

**Response `200`:** the finding. Every finding response carries
`status` (default `open`), `status_reopened` and `assignee` (`{ "id", "name" }`
or null; null too once the person has left the workspace).

### `POST /scans/{scan_id}/findings/{finding_id}/fix`
Has the AI write a fix for a code finding (`sast`, `configuration`, `logic`) and
open a pull request into the scanned branch. Returns `202` with the fix attempt;
the worker does the rest, so poll `GET /scans/{id}/fixes`. Needs write access to
the repository on GitHub (`403`). `422` when the finding cannot be fixed by a
code change, came from a pull request check, or the server has no GitHub App or
AI provider; `402` when the plan has no AI; `409` when a fix is in progress or
its pull request is still open (`detail.pr_url`); `429` at the workspace cap.

### `GET /scans/{scan_id}/fixes`
The scan's fix attempts, newest first:
```json
{
  "id": "...", "finding_id": "...",
  "status": "queued | running | succeeded | failed",
  "verification": "verified | partial | null",
  "base_branch": "main", "branch": "vemirix/fix-1a2b3c4d",
  "pr_number": 12, "pr_url": "https://github.com/acme/shop/pull/12",
  "summary": "...", "diff": "--- a/app.py ...", "error_message": null,
  "created_at": "...", "finished_at": "..."
}
```
`verified`: the scanners no longer report the finding, and report nothing new.
`partial`: nothing new, but only the AI triage agent had seen the finding.
`failed`: no pull request was opened; `error_message` says why. `diff` is masked.

### `GET /workspaces/{workspace_id}/repos/{repo_id}/dismissals`
The repository's dismissals, newest first:
`[{id, category, title, file_path, kind, reason, created_by, created_at}]`.

### `DELETE /workspaces/{workspace_id}/repos/{repo_id}/dismissals/{id}`
Stop applying a dismissal to future scans. Past scans are unchanged. `204`.

### `GET /scans/{scan_id}/architecture`

The architecture map ArchLens built for the scan. 404 when the scan has none
(ArchLens did not run or failed).

```json
{ "scan_id": "...", "archlens_version": "1.0.0",
  "model": { "meta": {}, "services": [], "groups": [], "nodes": [], "links": [],
             "flows": [], "findings": [], "rules": {} } }
```

`model` is ArchLens's own model with every path relative to the repository
(`services[].root` is the service's folder, `""` for the root). Each finding
from `GET /scans/{scan_id}/findings` carries `arch_node_id`: the component
(`"svc:OrderService"`, contains `:`) or service (`"svc"`) it sits on, or
`null`. Logic findings have category `logic`.

### `GET /scans/{scan_id}/report`
Download the PDF security report.

- **S3 backend:** `302` redirect to a presigned URL (valid 1 hour).
- **Local backend:** returns the PDF file directly.
- `404` if the scan has no `pdf_path` yet.

---

## Usage

### `GET /workspaces/{workspace_id}/usage`
AI token usage for the workspace (owner/admin only; `403` otherwise).

**Response `200`:**
```json
{
  "workspace_id": "uuid",
  "by_task": [
    {
      "provider": "anthropic",
      "task_name": "explain_finding",
      "calls": 231,
      "prompt_tokens": 288900,
      "completion_tokens": 79400,
      "total_tokens": 368300
    }
  ],
  "total_calls": 368,
  "total_tokens": 708120
}
```

> `by_task` is a **flat list** grouped by (provider, task_name) — not a nested
> object, and not keyed by provider. There is **no cost field**: the API meters
> tokens and calls but does not price them.

---

## Health

### `GET /health`
No auth required. Note: this is at the root, **not** under `/api/v1`.

**Response `200`:**
```json
{ "status": "ok", "version": "0.1.0", "app": "Vemirix" }
```

---

## Error Responses

Application errors (everything raised as a `VemirixError`) use this shape —
**not** a bare `detail`:

```json
{
  "error": "plan_limit_exceeded",
  "message": "Human-readable explanation, safe to show the user.",
  "detail": { "optional": "structured context" }
}
```

`error` is a stable machine-readable code; `message` is the prose to display;
`detail` is present only when there is structured context worth acting on.

Two other shapes exist and clients should handle all three:

- A raw FastAPI `HTTPException` returns `{ "detail": "..." }`.
- Request-validation failures (`422`) return `detail` as a list of
  `{loc, msg, type}` objects.

| HTTP Status | Meaning |
|---|---|
| `400` | Validation error |
| `402` | Plan limit exceeded — valid request, under-provisioned account |
| `401` | Missing or invalid token |
| `403` | Forbidden (insufficient role), or `github_reauth_required` (GitHub grant lapsed) |
| `404` | Resource not found |
| `409` | Conflict (e.g. duplicate email) |
| `422` | Request body failed schema validation |
| `429` | Rate limit exceeded |
| `500` | Internal server error |

---

## Clients

- **Web UI** — [`vemirix-frontend`](https://github.com/Holmsbergsviti/vemirix-frontend).
  `src/lib/api/types.ts` mirrors every shape above; `src/lib/api/endpoints.ts`
  has one function per endpoint. Change the types file first when this document
  changes, and the compiler will point at the screens that need updating.
- **Interactive OpenAPI** — served at `/docs` when `APP_ENV=development`,
  disabled in production by design.

---

## Domains

Network scanning is gated on proof that the workspace controls the host. Code
scanning needs none of this — GitHub does the authorising — but a hostname is
authorised by nobody, because anyone can type any hostname. Probing a host you
do not own is a criminal offence in most jurisdictions regardless of intent,
and *"the customer asked us to"* is not a defence if the customer was lying.

### `GET /workspaces/{workspace_id}/domains`
Every domain this workspace has started or completed verification for.

### `POST /workspaces/{workspace_id}/domains`
Body: `{"hostname": "example.com"}`. URLs, ports, trailing dots and mixed case
are all accepted and normalised to a bare hostname. IP addresses, `localhost`
and `.local` / `.internal` names are rejected — there is nothing to publish a
proof under.

**Idempotent.** Asking twice returns the same challenge, because the customer
may already have published the first token.

**Response `201`:**
```json
{
  "id": "uuid",
  "hostname": "example.com",
  "verified": false,
  "method": null,
  "verified_at": null,
  "last_checked_at": null,
  "last_error": null,
  "expires_in_days": 30,
  "instructions": {
    "dns_record_name": "_vemirix-challenge.example.com",
    "dns_record_type": "TXT",
    "dns_record_value": "vemirix-verification=<token>",
    "http_url": "https://example.com/.well-known/vemirix-challenge.txt",
    "http_file_contents": "vemirix-verification=<token>"
  }
}
```

The token is returned to the workspace that asked for it and to nobody else:
anyone who can read it can publish it, and publishing it is the entire proof.

### `POST /workspaces/{workspace_id}/domains/{domain_id}/verify`
Checks the challenge now. Safe to call repeatedly while DNS propagates. DNS is
tried first — control of the zone is the stronger claim — then the HTTP file.

The HTTP check requires the response body to **equal** the token, not contain
it. A single-page app answers `200` with its index for every path, and a
"contains" check would verify every SPA on the internet.

**Response `200`:** the same shape, with `verified`, `method` and `verified_at`
set, or `last_error` explaining what failed.

> **Verification expires after 30 days** and is re-checked automatically before
> any scan that needs it. Domains change hands; a pass from two months ago is
> evidence about two months ago.

### Workspace webhook

One webhook per workspace, managers only. Fires when a scan finishes and has
**new critical or high findings** versus the previous scan of the same branch.
Payload has `text` and `content`, so Slack and Discord incoming webhooks work
as is.

- `GET /workspaces/{id}/webhook` returns `{"url": ..., "secret": ...}` (both null if unset).
- `PUT /workspaces/{id}/webhook` with `{"url": "https://..."}` sets it. https only,
  checked by the SSRF guard. Returns a fresh `whsec_...` secret.
- `DELETE /workspaces/{id}/webhook` removes it.
- `POST /workspaces/{id}/webhook/test` sends a sample event; `{"status": 200, "ok": true}`.

Each request carries `X-Vemirix-Signature: sha256=<hmac of body with secret>`.
Redirects are not followed. Delivery failures never fail the scan.
