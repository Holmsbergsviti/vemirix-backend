# AGENTS.md

Guide for AI coding agents (Claude Code, Codex, Cursor, ...) working in this
repository. Humans: see README.md. To *use* Vemirix from an agent rather than
change it, see docs/agents.md.

## What this is

FastAPI API + ARQ worker that clones GitHub repositories, runs security
scanners (secrets, dependencies via OSV, SAST, git history, deployed-site
checks), scores risk 0-100, optionally runs an AI triage agent, and renders PDF
reports. Frontend lives in the separate `vemirix-frontend` repo; the HTTP API
is the seam.

## Setup and checks

```bash
python3 -m venv .venv && . .venv/bin/activate
make install-dev            # hash-locked deps from requirements-dev.txt
export APP_ENV=development APP_SECRET_KEY=dev-secret-0123456789abcdef \
       DATABASE_URL="sqlite+aiosqlite:///:memory:" REDIS_URL=redis://localhost:6379/0
ruff check app/ tests/ scripts/
pytest -q                   # in-memory SQLite; no Postgres/Redis needed
python -m evals.run_eval --check --quiet   # scanner quality gate (needs venv bandit on PATH)
```

CI runs exactly these three. All must pass before merging.

## Rules

- **Dependencies**: edit `pyproject.toml`, then `make lock` (needs uv). Never
  `pip install` unpinned packages into the image or CI.
- **Migrations**: `app/db/migrations/versions/NNNN_*.py`, numbered, hand-written.
  `tests/test_migration.py` fails if a model column is missing from migrations.
  Adding a value to a SQLAlchemy `Enum` column needs BOTH a migration
  (`ALTER TYPE ... ADD VALUE` on Postgres) AND the ORM Enum list.
- **Scanner changes**: must not drop precision/recall in `evals/`. Only move the
  baseline with `--update-baseline` and a reason in the commit message.
- **AI triage prompts/tools** (`app/ai/agent/`): bump `PROMPT_VERSION` on any change
  (`FIX_PROMPT_VERSION` in `fix_prompts.py` for the fix agent).
- **GitHub tokens**: always via `app/services/github_tokens.py`
  (`usable_token` / `workspace_token`), never `identity.access_token`. An expired
  GitHub grant is 403 `github_reauth_required`, never 401 (401 signs the user out).
- **Outbound HTTP to user-supplied hosts**: only through
  `app/services/web/safe_http.py` (SSRF guard).
- **Errors**: raise the classes in `app/core/errors.py`; responses are
  `{"error": code, "message": ...}`.
- **Access control**: every service function takes the acting user id and checks
  workspace membership. Agent/API-key code lives in `app/services/agent_service.py`
  and must also confine itself to the key's workspace (404 outside it).
- **API keys** (and MCP OAuth access tokens `vmo_...`, which resolve to a key)
  are accepted only on `/api/v1/agent/*` and `/mcp` (`app/api/agent_deps.py`).
  Do not add key auth to `app/api/deps.py`.
- Changing a response shape the frontend reads: update `vemirix-frontend`
  `src/lib/api/types.ts` in a matching PR.

## Map

| Path | What |
|---|---|
| `app/api/v1/endpoints/` | HTTP routes (thin; logic in services) |
| `app/services/` | business logic, access checks |
| `app/workers/tasks.py` | the scan pipeline |
| `app/scanners/` | secrets, deps, SAST (python + polyglot), history, web, architecture (ArchLens, Node subprocess) |
| `app/core/modes.py`, `plans.py` | scan modes and plan budgets |
| `app/ai/` | providers, triage agent, summaries |
| `app/mcp/` | MCP server for outside agents (`oauth.py`: sign-in for connectors) |
| `evals/` | labelled scanner benchmark |
| `docs/` | api.md, architecture.md, scanning.md, agents.md |
