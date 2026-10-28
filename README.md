# Vemirix

**AI-powered security clarity for Python teams.**

Vemirix scans Python GitHub repositories, produces high-confidence findings, scores
the repo's risk 0–100, and generates a clean, prioritized security report — without
drowning developers in noise.

> **Status:** v1 — live and running in production, with a web UI in
> [`vemirix-frontend`](https://github.com/Holmsbergsviti/vemirix-frontend).
> See [`ROADMAP.md`](ROADMAP.md) for what's next.

---

## Why Vemirix

Most security tools emit hundreds of low-value findings and leave developers to
sort real risks from noise. Vemirix focuses on the opposite:

- **High-confidence findings** — secrets, vulnerable dependencies, and dangerous code patterns.
- **Intelligent prioritization** — a deterministic 0–100 risk score plus an optional AI reasoning layer that explains *why a finding matters* and *what to do about it*.
- **Clear remediation** — an ordered fix plan with verification steps.
- **Developer-friendly reporting** — a branded PDF report, or JSON via the API.

**See it:** a [sample PDF report](docs/assets/vemirix-sample-report.pdf) and a
[full UI preview](docs/assets/vemirix-ui-preview.png) of the dashboard.

---

## Measured quality

Scanner changes are gated by a labelled benchmark ([`evals/`](evals/README.md)): 19 cases with
102 known issues across secrets, git history and multi-language SAST, including cross-file
taint cases. Current baseline: **100% precision, 93.1% recall (F1 96.5%)**, zero duplicate
reports. `make eval-check` fails CI on any regression.

---

## Features

| Area | What it does |
|---|---|
| **Secrets scanning** | Regex + Shannon-entropy detection of API keys, tokens, and credentials. Evidence is always masked before storage or AI. |
| **Dependency scanning** | Parses `requirements*.txt` / `pyproject.toml` and queries the [OSV](https://osv.dev) database for known CVEs, with upgrade hints. |
| **Static analysis (SAST)** | [Bandit](https://bandit.readthedocs.io) for Python, plus built-in taint-aware rules for JavaScript/TypeScript, Go, Java, Ruby, PHP and C#; tests/vendored code excluded to cut noise. |
| **Risk scoring** | Deterministic 0–100 score with severity weights, confidence scaling, and diminishing returns. Works with zero AI calls. |
| **AI reasoning (optional)** | Executive summary, per-finding explanations, and an ordered fix plan via OpenAI or Anthropic. Degrades gracefully when no key is set. |
| **Reports** | Jinja2 + WeasyPrint PDF, stored locally or on S3 / Cloudflare R2 with presigned download URLs. |
| **Platform** | GitHub OAuth + email/password auth, personal & org workspaces with roles, repo linking, async scan jobs, scan history, AI-usage metering. |

---

## Repositories

Vemirix is two repos with the HTTP API as the seam between them:

| Repo | Contents | Deploys to |
|---|---|---|
| **`vemirix-backend`** (this one) | FastAPI API, ARQ worker, scanners, AI layer, PDF reports | Railway / Render |
| [**`vemirix-frontend`**](https://github.com/Holmsbergsviti/vemirix-frontend) | Next.js web app — marketing site + product dashboard | Vercel |

[`docs/api.md`](docs/api.md) is the contract. The frontend's
`src/lib/api/types.ts` mirrors it shape for shape, so **any change to a response
model here means an update to `docs/api.md` in the same commit** — the client is
written from that document.

---

## Architecture

```
GitHub OAuth → API (FastAPI) → Job Queue (Redis / ARQ) → Worker
                                                             ↓
                                                Clone repo (sandbox)
                                                             ↓
                                        Scanners (secrets · deps · SAST)
                                                             ↓
                                          Normalize + deduplicate (fingerprints)
                                                             ↓
                                          AI engine (risk score + reasoning)
                                                             ↓
                                              Store findings (PostgreSQL)
                                                             ↓
                                          Render PDF → object storage (S3/R2)
```

The API and the worker run from **one Docker image**, switched by the `WORKER_MODE`
env var. Full component breakdown in [`docs/architecture.md`](docs/architecture.md);
API reference in [`docs/api.md`](docs/api.md).

### Tech stack

Python 3.11+ · FastAPI · SQLAlchemy 2 (async) + Alembic · PostgreSQL · Redis + ARQ ·
Pydantic v2 · WeasyPrint + Jinja2 · Bandit · OSV · OpenAI / Anthropic · structlog ·
Docker.

---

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

---

## Deployment

Vemirix runs as four services: **API**, **worker**, **PostgreSQL**, **Redis**.

- **Railway** — step-by-step guide in [`DEPLOY.md`](DEPLOY.md) (`railway.toml` included).
- **Render** — one-click Blueprint via `render.yaml`.

Both run migrations automatically on the API's first boot (`docker-entrypoint.sh`).

---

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

Keys, scopes, tools and a CI example: [`docs/agents.md`](docs/agents.md).

---

## What gets scanned

**Secrets and dependencies in any language OSV covers** — Python, JavaScript /
TypeScript, Go, Ruby, Java, PHP, Rust and C#. **Static analysis** covers Python
(Bandit) and JavaScript / TypeScript, Go, Java, Ruby, PHP and C# (Vemirix's own
rules: SQL and command injection, SSRF, path traversal, XSS, open redirects,
unsafe deserialization, disabled TLS verification, weak crypto), following
request input from the handler that reads it into the service or helper in
another file that misuses it. A scan of a
repository containing other languages — Rust, Kotlin, Swift, C/C++ — says so in
the report rather than quietly returning nothing for them.

Scanners honour a `.vemirixignore` in the repository root (gitignore subset),
plus a built-in exclusion list for vendored code, virtualenvs and build output.
Credentials that carry two or more independent signals of not being live — a
test path, a placeholder value, a `sk_test_` prefix, a `FAKE_` identifier — are
suppressed; one signal caps the severity at `low` and says why.

Full policy, including the Bandit checks that are disabled and the severities
that are overridden: **[`docs/scanning.md`](docs/scanning.md)**.

## Configuration

All settings live in `app/core/config.py` (pydantic-settings) and are overridable by
environment variables. See [`.env.example`](.env.example) for the full list. Key ones:

| Variable | Purpose |
|---|---|
| `APP_SECRET_KEY` | JWT signing secret (**required** in production; `make secret`). |
| `APP_ENV` | `development` \| `staging` \| `production` (docs are disabled in production). |
| `DATABASE_URL` | PostgreSQL DSN (`postgres://` / `postgresql://` are auto-normalized to asyncpg). |
| `REDIS_URL` | Redis DSN, including authenticated `redis://default:…@host:6379`. |
| `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` | GitHub OAuth app credentials. |
| `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` | Optional — enables the AI reasoning layer. |
| `STORAGE_BACKEND` | `local` or `s3` (S3 / Cloudflare R2). |

---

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

---

## Testing

```bash
make test
```

The suite covers auth, normalization & risk scoring, the scan API, the dependency
scanner, report building, workspaces, AI graceful-degradation, and a
migration-vs-models drift check. CI runs lint + tests on every push
(`.github/workflows/ci.yml`).

---

## Security

Vemirix operates only on repositories the user is authorized to access, performs
**defensive, read-only** analysis, and never runs destructive or exploitative tests
in v1. Secrets are masked before they're stored or sent to any LLM. See
[`SECURITY.md`](SECURITY.md) for the full posture and known limitations, and how to
report a vulnerability.

## Roadmap

Continuous scanning, CI/CD integration, an agentic AI security layer, and
authorized dynamic testing — see [`ROADMAP.md`](ROADMAP.md).

The first Phase v3 capability, the triage agent, is in `app/ai/agent/`: it
rules each static-analysis finding exploitable, needs review or not exploitable
(`agent_verdict` / `agent_rationale` on `Finding`), and checks Python code for
the SSRF, path traversal and unverified-JWT flaws Bandit has no rule for. See
`docs/architecture.md`.

## Maintainer

Built and maintained by Vlad.

## License

Private repository — all rights reserved.
