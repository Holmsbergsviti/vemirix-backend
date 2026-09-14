<!--
Architecture notes for Vemirix backend.

Purpose:
- Explains the main components (API, queue, worker, scanners, AI layer, report generator).
- This is the quick reference so future-you remembers why things are structured this way.
-->

# Vemirix Backend Architecture

## Overview

```
GitHub OAuth → API (FastAPI) → Job Queue (Redis/ARQ) → Worker
                                                            ↓
                                               Clone Repo (sandbox)
                                                            ↓
                                          Scanners (secrets, deps, SAST)
                                                            ↓
                                               Normalize + Deduplicate
                                                            ↓
                                                    AI Engine (LLM)
                                                            ↓
                                           Store Findings (PostgreSQL)
                                                            ↓
                                               Generate PDF (WeasyPrint)
                                                            ↓
                                              Upload PDF (S3 / local)
```

---

## Components

### API Server (`app/main.py`, `app/api/`)

FastAPI application. Handles:
- User auth (JWT, GitHub OAuth)
- Workspace + repo management
- Scan job creation and status polling
- Findings retrieval
- PDF report download

**Auth:** JWT HS256. Access token (30min) + refresh token (30 days).
Stored in the `Authorization: Bearer` header. Refresh via `/auth/refresh`.

**CORS:** Configurable via `CORS_ORIGINS` env var (comma-separated).

---

### Worker (`app/workers/`)

Runs as a separate process via ARQ (async Redis queue).

**Entry point:** `arq app.workers.runner.WorkerSettings`

**`run_scan()` pipeline:**
1. Pull `ScanJob` from DB, mark `running`
2. Fetch GitHub clone URL using the workspace owner's OAuth token
3. `git clone --depth=1` into a temp sandbox dir
4. Run all scanners in sequence (secrets → deps → SAST)
5. Normalize raw findings (dedup by fingerprint, mask secrets evidence)
6. Run AI engine (risk score, executive summary, per-finding explanations, fix plan)
7. Persist `Finding` rows to PostgreSQL
8. Render PDF via Jinja2 + WeasyPrint
9. Upload PDF via storage service (local or S3/R2)
10. Mark job `completed`, clean up temp dir

Any exception → job marked `failed`, error stored in `error_message`.

---

### Scanners (`app/scanners/`)

Three scanners, all producing `RawFinding` objects:

| Scanner | What it finds | How |
|---|---|---|
| `SecretsScanner` | API keys, tokens, credentials | Regex patterns + Shannon entropy |
| `DepsScanner` | Vulnerable dependencies | OSV API CVE lookup (requirements.txt + pyproject.toml) |
| `SASTScanner` | Insecure code patterns | Bandit subprocess (JSON output) |

**Normalization (`normalize.py`):**
- Maps severity strings to canonical values
- Generates a fingerprint (SHA-256 of scanner+category+title+file+line, 16 hex chars)
- Deduplicates by fingerprint (first occurrence wins)
- Redacts secrets evidence before storage and AI

---

### AI Engine (`app/ai/`)

Runs after scanning. Accepts a list of `CanonicalFinding` objects and returns `AnalysisResult`.

**Tasks (all async, parallel where possible):**
1. `risk_score.py` — deterministic weighted scoring (no LLM call)
2. `executive_summary.py` — overview + top risks + immediate actions
3. `explain_finding.py` — per-finding explanation (batched)
4. `generate_fix_plan.py` — ordered remediation steps with priority

**Providers:**
- OpenAI (`gpt-4o`, `gpt-4o-mini`)
- Anthropic (`claude-3-5-sonnet`, `claude-haiku`)
- Configurable via `AI_DEFAULT_PROVIDER` + `AI_DEFAULT_MODEL_PROFILE`
- Automatic fallback if primary provider fails

**Token usage** is recorded per-task in `AIUsageRecord` for metering.

---

### Storage (`app/services/storage_service.py`)

Abstracts PDF storage:

| Backend | When | How |
|---|---|---|
| `local` | dev | writes to `/tmp/vemirix-clones/reports/` |
| `s3` | production | uploads to S3 or Cloudflare R2; returns presigned URL |

Set via `STORAGE_BACKEND` env var.

---

### Database (`app/db/`, `app/models/`)

PostgreSQL via SQLAlchemy 2.x async (`asyncpg`). Alembic for migrations.

**Schema:**

```
User ──< GitHubIdentity
     ──< PasswordIdentity
     ──< WorkspaceMember >── Workspace ──< Repo ──< ScanJob ──< Finding
                                                              ──< AIUsageRecord
```

All models use `Mapped[T]` typed columns (SQLAlchemy 2.x style).
UUIDs as primary keys. `TimestampMixin` adds `created_at`/`updated_at` everywhere.

---

### PDF Reports (`app/services/report_service.py`, `app/templates/report.html`)

WeasyPrint renders a Jinja2 HTML template to PDF.

The template uses Vemirix dark-theme branding and includes:
- Risk score circle
- Severity breakdown pills
- Executive summary (AI-generated)
- Findings table (severity-sorted)
- Per-finding detail cards with AI explanation + remediation
- Ordered fix plan

---

## Clients

The API is the product surface; everything else is a client of it.

| Client | Repo | Notes |
|---|---|---|
| Web UI | [`vemirix-frontend`](https://github.com/Holmsbergsviti/vemirix-frontend) | Next.js 15. Marketing site is static; the `/app` subtree is client-rendered, because auth is a bearer token held in the browser and there is no server session to prerender behind. |
| OpenAPI / Swagger | built in | `/docs`, enabled only when `APP_ENV=development`. |
| CI, scripts | — | Same endpoints, same bearer token. |

`docs/api.md` is the contract. The frontend's `src/lib/api/types.ts` mirrors it,
so a change to any `*Out` model needs the doc updated in the same commit.

**CORS.** `CORS_ORIGINS` must list the frontend's origin. It defaults to
`http://localhost:3000,http://localhost:5173`, which already covers a local
Next.js dev server; a deployed frontend needs its origin added, and
`FRONTEND_URL` set.

---

## Configuration

All config lives in `app/core/config.py` (pydantic-settings).
Environment variables override defaults. See `.env.example` for the full list.

---

## Deployment

**Docker:** single image, mode switched via `WORKER_MODE` env var.
- `WORKER_MODE=false` → uvicorn API server
- `WORKER_MODE=true` → ARQ worker

**Render:** `render.yaml` defines both services + Postgres + Redis.

**Required services:** PostgreSQL 16, Redis 7.

---

## Key Design Decisions

- **Secrets are never stored raw.** Evidence for `category=secrets` findings is always redacted before DB write and before LLM calls.
- **AI is optional.** If all LLM calls fail, the scan still completes with scanner-only findings and a deterministic risk score.
- **Fingerprinting** ensures the same issue found across multiple scans isn't duplicated. Stable across rescans of the same code.
- **One image, two modes** keeps deployment simple — no separate Docker images to maintain.
