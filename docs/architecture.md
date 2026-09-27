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
                                    (S3 only) Render + upload a PDF copy
```

The report itself is **not** produced here. It is rendered by the API, from the
database, when someone asks for one — see *Reports* below.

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
8. If `STORAGE_BACKEND=s3`, render a PDF copy and upload it
9. Mark job `succeeded`, clean up temp dir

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

### Reports (`app/services/report_service.py`)

`GET /scans/{id}/report` renders the PDF **on request**, from the scan and its
findings, in a threadpool (~0.75s). Nothing is read from disk.

This is deliberate, and it is a correction. Reports used to be rendered by the
worker and written to `clone_base_dir/reports/`. The API and the worker are
separate services with separate filesystems, so the API could never read that
file and every download failed with "PDF file not found on disk." Local storage
only ever worked on a laptop running both processes.

A report is a pure function of data already in Postgres, so rendering it on
demand removes the failure mode rather than relocating it: nothing to lose to a
redeploy, nothing to go stale when a finding is suppressed, and no PDF rendered
for the scans nobody downloads.

### Storage (`app/services/storage_service.py`)

Optional. Only used when `STORAGE_BACKEND=s3`, in which case the worker uploads
a copy and the API answers with a presigned URL instead of rendering. It is an
optimisation for volume, not a requirement.

| Backend | Effect |
|---|---|
| `local` *(default)* | nothing is stored; the API renders each report on request |
| `s3` | worker uploads to S3 / Cloudflare R2; API returns a presigned URL |

`local` must not be read as "stores files locally in production" — with two
services that cannot work, which is what the bug above was.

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

### Dependency resolution is not reproducible

The image installs with `pip install -e "."` straight from `pyproject.toml`,
and `pyproject.toml` specifies lower bounds only. There is no lockfile, so two
builds of the same commit, made on different days, can install different
versions. The two Railway services build independently, so they also drift
apart from each other.

This has caused one production incident so far. SQLAlchemy 2.1 moved `greenlet`
from an unconditional dependency to the `[asyncio]` extra. The API image had
been built while 2.0 was current and kept running; the next worker build
resolved 2.1, installed no `greenlet`, and crash-looped on
`from sqlalchemy.ext.asyncio import ...` in `app/db/session.py`. No commit
touched the worker. The failure arrived on its own, and it landed on the
service with no healthcheck, so nothing rolled it back -- scans queued and
never ran.

Upper bounds have been added where a version is known to matter, but they are
patches over the symptom. The fix is a lockfile built against `python:3.12-slim`
(the image base), installed before the editable install, so that a given commit
produces a byte-identical dependency set on every build. Until that exists,
treat any deploy as capable of changing dependencies underneath the code, and
redeploy the API and the worker together so the two services stay on one set.

---

## Key Design Decisions

- **Secrets are never stored raw.** Evidence for `category=secrets` findings is always redacted before DB write and before LLM calls.
- **AI is optional.** If all LLM calls fail, the scan still completes with scanner-only findings and a deterministic risk score.
- **Fingerprinting** ensures the same issue found across multiple scans isn't duplicated. Stable across rescans of the same code.
- **One image, two modes** keeps deployment simple — no separate Docker images to maintain.
