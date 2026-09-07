# Vemirix

AI-powered security clarity for Python teams.

---

## 🚀 Vision

Modern security tools generate excessive findings and overwhelm developers.

Vemirix focuses on:

- High-confidence findings
- Intelligent prioritization
- Clear remediation guidance
- Clean, developer-friendly reporting

Our goal is to become a continuous security clarity layer for modern development teams.

---

## 🏗️ Current Scope (v1)

- GitHub integration (public & private repositories)
- Python repository scanning
- Secrets detection
- Dependency vulnerability analysis
- Static security analysis
- AI-powered prioritization layer
- Risk scoring (0–100)
- Professional PDF report generation

---

## 🔒 Safety & Scope

Vemirix operates under explicit user authorization.

It is designed for defensive security analysis and does not perform destructive or exploitative testing.

---

## 🛠️ Architecture Overview

- Python backend (FastAPI)
- Worker queue for asynchronous scans (ARQ + Redis)
- Containerized sandbox execution
- Normalized findings schema (PostgreSQL)
- AI reasoning layer for prioritization and remediation guidance (OpenAI / Anthropic)
- PDF report generation (WeasyPrint + Jinja2)
- Object storage for reports (local disk / S3 / Cloudflare R2)

See [`docs/architecture.md`](docs/architecture.md) for the full breakdown.

---

## ⚙️ Local Setup

**Requirements:** Python 3.11+, Docker, Git

```bash
# 1. Clone and install deps
git clone https://github.com/Holmsbergsviti/vemirix-backend.git
cd vemirix-backend
pip install -e ".[dev]"

# 2. Configure environment
cp .env.example .env
# Edit .env — set DATABASE_URL, REDIS_URL, GITHUB_CLIENT_ID/SECRET, OPENAI_API_KEY

# 3. Start backing services
docker compose -f docker_compose.yml up postgres redis -d

# 4. Run migrations
make migrate

# 5. Seed dev data (optional)
make seed

# 6. Start API + worker (two terminals)
make run
make worker
```

API docs available at: `http://localhost:8000/docs`

---

## 🐳 Full Docker Stack

```bash
# Build and start everything (API + worker + Postgres + Redis)
make docker-up

# Tear down
make docker-down
```

---

## ☁️ Deploy to Render (one-click)

1. Push to GitHub
2. Go to [render.com](https://render.com) → **New → Blueprint**
3. Connect this repo — Render reads `render.yaml` and creates all services
4. Fill in the secret env vars in the Render dashboard (API keys, secret key, S3 creds)
5. Run the initial migration via Render Shell: `make migrate`

See [`.env.example`](.env.example) for all required variables.

---

## 🧪 Tests

```bash
make test
make test-cov   # with coverage report
```

---

## 🔧 Developer Commands

```bash
make run          # Start API server
make worker       # Start background worker
make migrate      # Apply DB migrations
make migrate-auto MSG="add table"  # Generate new migration
make seed         # Seed dev data
make lint         # Lint with ruff
make format       # Format with black + ruff --fix
make typecheck    # Type-check with mypy
make secret       # Generate a secure APP_SECRET_KEY
```

---

## 📖 Documentation

- [`docs/api.md`](docs/api.md) — Full API endpoint reference
- [`docs/architecture.md`](docs/architecture.md) — Architecture overview

---

## 📌 Roadmap

- Continuous scanning
- CI/CD integration
- Multi-language support
- API & web application analysis
- Automated remediation suggestions

---

## 👤 Maintainer

Built and maintained by Vlad.

---

## ⚖️ License

Private repository – All rights reserved.
