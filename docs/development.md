# Vemirix backend: developer guide

How to run, configure, deploy and test the Vemirix API and worker. For what
the product does, see the [README](../README.md). Rules for AI coding agents are
in [AGENTS.md](../AGENTS.md).

---

## Architecture

```
GitHub OAuth → API (FastAPI) → Job Queue (Redis / ARQ) → Worker
                                                             ↓
                                                Clone repo (sandbox)
                                                             ↓
                                Scanners (secrets · deps · SAST · git history · deployed site)
                                                             ↓
                                          Normalize + deduplicate (fingerprints)
                                                             ↓
                     Risk score + AI triage agent and reasoning (deep mode)
                                                             ↓
                                              Store findings (PostgreSQL)
                                                             ↓
                                          Render PDF → object storage (S3/R2)
```

The API and the worker run from **one Docker image**, switched by the `WORKER_MODE`
env var. Full component breakdown in [`docs/architecture.md`](architecture.md);
API reference in [`docs/api.md`](api.md).

### Tech stack

Python 3.11+ · FastAPI · SQLAlchemy 2 (async) + Alembic · PostgreSQL · Redis + ARQ ·
Pydantic v2 · WeasyPrint + Jinja2 · Bandit · OSV · OpenAI / Anthropic · structlog ·
Docker.

## Quickstart (local)

**Requirements:** Python 3.11+, Docker, Git.

```bash
# 1. Clone and install
git clone https://github.com/Holmsbergsviti/vemirix-backend.git
cd vemirix-backend
make install-dev        # exact versions from requirements-dev.txt

# 2. Configure
cp .env.example .env
make secret            # generate APP_SECRET_KEY, paste into .env

# 3. Start Postgres + Redis
docker compose -f docker_compose.yml up postgres redis -d

# 4. Migrate + (optional) seed
make migrate
make seed

# 5. Run API + worker (two terminals)
make run
make worker
```

Interactive API docs: `http://localhost:8000/docs` (enabled when `APP_ENV=development`).

### Full Docker stack

```bash
make docker-up      # API + worker + Postgres + Redis
make docker-down
```

## Deployment

Vemirix runs as four services: **API**, **worker**, **PostgreSQL**, **Redis**.

- **Railway** — step-by-step guide in [`DEPLOY.md`](../DEPLOY.md) (`railway.toml` included).
- **Render** — one-click Blueprint via `render.yaml`.

Both run migrations automatically on the API's first boot (`docker-entrypoint.sh`).

## Running a scan (API flow)

All endpoints are under `/api/v1`. Authenticate, link a repo, start a scan, read findings:

1. `GET  /auth/github/authorize` → open the returned `url`, authorize → callback returns an `access_token`.
2. `GET  /workspaces` → your personal workspace `id`.
3. `GET  /github/repos` → pick a repo.
4. `POST /workspaces/{workspace_id}/repos` → attach it; returns a repo `id`.
5. `POST /scans` → `{ "repo_id": "...", "mode": "standard" }` → returns a scan `id` (modes: `GET /scans/modes`).
6. `GET  /scans/{scan_id}` → poll until `status: "succeeded"` (`queued` → `running` → `succeeded` | `failed` | `cancelled`).
7. `GET  /scans/{scan_id}/findings` → results.
8. `GET  /scans/{scan_id}/report` → PDF.

### AI agents and automation

AI agents (Claude Code, Cursor, any MCP client) and CI jobs use a workspace
**API key** instead of a session: an MCP server at `/mcp` and a small REST API
under `/api/v1/agent`. One line for Claude Code:

```bash
claude mcp add --transport http vemirix https://<api-host>/mcp --header "Authorization: Bearer vmx_..."
```

Keys, scopes, tools and a CI example: [`docs/agents.md`](agents.md).

## Configuration

All settings live in `app/core/config.py` (pydantic-settings) and are overridable by
environment variables. See [`.env.example`](../.env.example) for the full list. Key ones:

| Variable | Purpose |
|---|---|
| `APP_SECRET_KEY` | JWT signing secret (**required** in production; `make secret`). |
| `APP_ENV` | `development` \| `staging` \| `production` (docs are disabled in production). |
| `DATABASE_URL` | PostgreSQL DSN (`postgres://` / `postgresql://` are auto-normalized to asyncpg). |
| `REDIS_URL` | Redis DSN, including authenticated `redis://default:…@host:6379`. |
| `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` | GitHub OAuth app credentials. |
| `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` | Optional — enables the AI reasoning layer. |
| `STORAGE_BACKEND` | `local` or `s3` (S3 / Cloudflare R2). |

## Developer commands

```bash
make run          # API server
make worker       # background worker
make migrate      # apply migrations
make seed         # seed dev data
make test         # run tests
make test-cov     # tests with coverage
make lint         # ruff
make format       # black + ruff --fix
make typecheck    # mypy
make secret       # generate an APP_SECRET_KEY
```

## Testing

```bash
make test
```

The suite covers auth, normalization & risk scoring, the scan API, the dependency
scanner, report building, workspaces, AI graceful-degradation, and a
migration-vs-models drift check. CI runs lint, tests and the scanner benchmark on every push
(`.github/workflows/ci.yml`).
