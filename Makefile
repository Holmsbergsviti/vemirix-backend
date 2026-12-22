# Developer shortcuts for common tasks.
#
# Purpose:
# - One-command workflows (run, test, lint, format, migrate, seed).
# - Keeps commands consistent and easy to remember.

.PHONY: run worker test lint format migrate migrate-auto seed docker-build docker-up docker-down docker-logs install install-dev lock eval eval-check eval-json eval-baseline eval-agent

# ── Local dev ─────────────────────────────────────────────────────────────────

# Start the API server (requires .env, Postgres + Redis running)
run:
	uvicorn app.main:app --reload --host 0.0.0.0 --port 8000

# Start the ARQ background worker
worker:
	arq app.workers.runner.WorkerSettings

# ── Dependencies ──────────────────────────────────────────────────────────────

# Installs the exact versions in the lockfiles, not whatever is newest today.
install:
	pip install --upgrade pip && pip install --require-hashes -r requirements.txt && pip install --no-deps -e .

install-dev:
	pip install --upgrade pip && pip install --require-hashes -r requirements-dev.txt && pip install --no-deps -e .

# Re-resolve both lockfiles after changing dependencies in pyproject.toml.
# Add --upgrade-package <name> to move one package, or --upgrade for all.
# Needs uv (https://docs.astral.sh/uv/).
lock:
	uv pip compile pyproject.toml --universal --python-version 3.11 --generate-hashes -o requirements.txt $(ARGS)
	uv pip compile pyproject.toml --extra dev --universal --python-version 3.11 --generate-hashes -o requirements-dev.txt $(ARGS)

# ── Tests ─────────────────────────────────────────────────────────────────────

test:
	pytest tests/ -v

test-cov:
	pytest tests/ -v --cov=app --cov-report=term-missing

# ── Scanner quality ────────────────────────────────────────────────────────────
#
# Runs the scanners against the labelled corpus in evals/ and reports
# precision, recall and duplication. Any change to a scanner has to move
# these numbers or it has not been shown to help. See docs/scanning.md.

# Score the corpus and print the per-case report
eval:
	python -m evals.run_eval

# CI gate: non-zero exit if precision or recall fell, or noise rose
eval-check:
	python -m evals.run_eval --check --quiet

# Machine-readable report (usage: make eval-json OUT=report.json)
eval-json:
	python -m evals.run_eval --json "$(or $(OUT),eval-report.json)"

# Blind check on public vulnerable apps outside the corpus (needs network; not in CI)
eval-external:
	python -m evals.external --check

# Accept the current numbers as the new baseline. Say why in the commit.
eval-baseline:
	python -m evals.run_eval --update-baseline

# Scanners + AI triage agent. Calls a model (needs ANTHROPIC_API_KEY or
# OPENAI_API_KEY) and is scored against evals/agent_baseline.json.
eval-agent:
	python -m evals.run_eval --agent $(ARGS)

# ── Lint + format ─────────────────────────────────────────────────────────────

lint:
	ruff check app/ tests/

format:
	black app/ tests/ && ruff check --fix app/ tests/

typecheck:
	mypy app/

# ── Database migrations ───────────────────────────────────────────────────────

# Apply all pending migrations
migrate:
	alembic upgrade head

# Downgrade one revision
migrate-down:
	alembic downgrade -1

# Auto-generate a new migration (usage: make migrate-auto MSG="add users table")
migrate-auto:
	alembic revision --autogenerate -m "$(MSG)"

# Show current migration state
migrate-status:
	alembic current

# ── Seed ─────────────────────────────────────────────────────────────────────

seed:
	python scripts/dev_seed.py

init-db:
	python scripts/init_db.py

# ── Docker ────────────────────────────────────────────────────────────────────

docker-build:
	docker build -t vemirix-backend .

docker-up:
	docker compose -f docker_compose.yml up --build

docker-up-d:
	docker compose -f docker_compose.yml up --build -d

docker-down:
	docker compose -f docker_compose.yml down

docker-down-v:
	docker compose -f docker_compose.yml down -v

docker-logs:
	docker compose -f docker_compose.yml logs -f

# ── Helpers ───────────────────────────────────────────────────────────────────

# Generate a secure random secret key
secret:
	python3 -c "import secrets; print(secrets.token_hex(32))"