# Vemirix Project Board

This document tracks the scope, roadmap, and status of **Vemirix v1**. It is
maintained by **Vlad** (solo maintainer).

---

## 1) Mission

Build **Vemirix v1**: a browser-based SaaS that scans **Python GitHub repos** (public & private),
produces **high-confidence findings**, a **0–100 risk score**, a **prioritized fix plan**, and a **PDF report**.

Primary early user: **Python dev teams**.
Long-term: expand to more languages, continuous scanning, CI/CD, PR fixes.

---

## 2) System Overview

Vemirix is a single FastAPI backend with an async worker. The whole system is
maintained by one person, so the codebase is organized by concern rather than by
owner:

**Intelligence / Security Engine**
- what is a vulnerability, severity + confidence
- deduplication + prioritization
- fix plan + executive summary logic
- risk score algorithm
- Python scanner modules (secrets, dependencies, SAST)

**Platform / SaaS System**
- auth + sessions
- workspaces/orgs + roles + invites
- GitHub OAuth integration + repo linking
- job queue + workers + sandbox orchestration
- database models + migrations
- PDF rendering + report download
- deployment + reliability

See [`docs/architecture.md`](docs/architecture.md) for the full breakdown and
[`docs/api.md`](docs/api.md) for the API reference.

---

## 3) Code Map

| Area | Location |
|---|---|
| Scanners | `app/scanners/**`, `app/scanners/python/**`, `app/scanners/normalize.py` |
| AI engine | `app/ai/**` (`engine.py`, `risk_score.py`, `tasks/**`, `knowledge/**`) |
| API | `app/api/**`, `app/api/v1/endpoints/**` |
| Services | `app/services/**` |
| Models & DB | `app/models/**`, `app/db/**` + migrations |
| Workers | `app/workers/**` |
| Report template | `app/templates/**` |
| Scripts | `scripts/**` |
| Deploy | `Dockerfile`, `docker_compose.yml`, `render.yaml`, `railway.toml` |
| Tests | `tests/**` |

---

## 4) Working Style

- Work on feature branches; keep PRs small (1–3 days of work max).
- No direct commits to `main`; open a PR even when working solo (keeps history reviewable).
- Interface changes (finding format, scan job flow, report structure) require updating this document.

---

## 5) v1 Deliverables — Status

All v1 deliverables are **complete**. Grouped by area:

### Findings & scoring
- [x] Finding schema (severity, confidence, location, evidence, remediation) with secret masking — Pydantic/ORM validated
- [x] Risk score (0–100) with severity weights + confidence scaling + top-contributor breakdown
- [x] Normalization: raw scanner output → canonical findings, dedupe by fingerprint, consistent secret masking

### Scanners
- [x] Secrets scanner — regex patterns + Shannon entropy, file/line + masked evidence
- [x] Dependency scanner — `requirements.txt` / `pyproject.toml`, OSV API CVE lookup, upgrade hints
- [x] Python SAST — Bandit integration mapped to canonical findings

### AI reasoning layer
- [x] AI engine orchestrating executive summary, per-finding explanations, and fix plan
- [x] Provider abstraction (OpenAI + Anthropic) with fallback; graceful degradation when no key is set
- [x] Per-task AI usage metering

### Platform
- [x] Auth: email/password + GitHub OAuth, JWT access/refresh, hashed passwords
- [x] Personal workspace auto-created on signup; orgs, roles (owner/admin/member), invites
- [x] GitHub connection + repo listing + attach repo to workspace
- [x] Job queue + ARQ worker: `queued → running → succeeded/failed`
- [x] Worker sandbox clone using GitHub token; commit hash recorded for reproducibility
- [x] Findings persisted per job; scan history per repo
- [x] End-to-end pipeline: scan → normalize → AI → store → PDF
- [x] PDF report generation (WeasyPrint + Jinja2) with secure download endpoint
- [x] Audit-friendly structured logging; safe, consistent error responses

### Infrastructure
- [x] Alembic migration in lockstep with the ORM models (verified by a test)
- [x] Dockerfile + compose stack (API + worker + Postgres + Redis)
- [x] Render / Railway deploy configs
- [x] Test suite (auth, normalization, risk score, scans, deps, report, workspaces, migration) + CI

---

## 6) Roadmap (post-v1)

- Continuous scanning + scheduled re-scans
- CI/CD integration (GitHub checks / PR annotations)
- Automated remediation suggestions (PR fixes)
- Multi-language support beyond Python
- API & web-application analysis

---

## 7) Non-Negotiables

- No destructive testing in v1.
- Secrets must never be stored unmasked or sent to AI providers.
- Interface changes require updating this document.

---

## 8) Change Log

- **v1 completed & hardened** (07.09.2026): full end-to-end pipeline verified; Alembic migration
  brought in sync with the ORM models; scan pipeline count write-back, dev seed, and engine
  configuration fixed; lint cleaned; test suite and CI added; security self-review documented
  in [`SECURITY.md`](SECURITY.md).
- Project transitioned to a single maintainer (Vlad).
- v1 created: (02.03.2026)
