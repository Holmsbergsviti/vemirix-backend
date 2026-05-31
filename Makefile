# Developer shortcuts for common tasks.
#
# Purpose:
# - One-command workflows (run, test, lint, format, migrate, seed).
# - Keeps commands consistent and easy to remember.

.PHONY: run worker test lint format migrate migrate-auto seed docker-build docker-up docker-down docker-logs install install-dev

# ── Local dev ─────────────────────────────────────────────────────────────────

# Start the API server (requires .env, Postgres + Redis running)
run:
	uvicorn app.main:app --reload --host 0.0.0.0 --port 8000

# Start the ARQ background worker
worker:
	arq app.workers.runner.WorkerSettings

# ── Dependencies ──────────────────────────────────────────────────────────────

install:
	pip install --upgrade pip && pip install -e "."

install-dev:
	pip install --upgrade pip && pip install -e ".[dev]"

# ── Tests ─────────────────────────────────────────────────────────────────────

test:
	pytest tests/ -v

test-cov:
	pytest tests/ -v --cov=app --cov-report=term-missing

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