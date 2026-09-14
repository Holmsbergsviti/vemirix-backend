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

Vemirix is two repositories: a FastAPI backend with an async worker
(**this repo**), and a Next.js web app
([`vemirix-frontend`](https://github.com/Holmsbergsviti/vemirix-frontend)). The
HTTP API is the seam — [`docs/api.md`](docs/api.md) is the contract, and the
frontend's `src/lib/api/types.ts` mirrors it shape for shape.

The whole system is maintained by one person, so the codebase is organized by
concern rather than by owner:

**Intelligence / Security Engine**
- what is a vulnerability, severity + confidence
- deduplication + prioritization
- fix plan + executive summary logic
- risk score algorithm
- Python scanner modules (secrets, dependencies, SAST)

**Web UI** (separate repo)
- marketing site: landing, how-it-works, pricing, security posture, API docs
- dashboard: auth, workspaces, repo linking, scan runs, findings triage, usage
- demo mode backed by fixtures, so the UI runs with no backend attached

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
| **Web UI** | separate repo: [`vemirix-frontend`](https://github.com/Holmsbergsviti/vemirix-frontend) — `src/lib/api/**` mirrors this API |

---

## 4) Working Style

- Work on feature branches; keep PRs small (1–3 days of work max).
- No direct commits to `main`; open a PR even when working solo (keeps history reviewable).
- Interface changes (finding format, scan job flow, report structure) require updating this document.
- **Any change to a Pydantic `*Out` model also requires updating
  [`docs/api.md`](docs/api.md) in the same commit**, and opening a matching PR on
  `vemirix-frontend` (`src/lib/api/types.ts`). The doc is not a description of
  the API — it is what the client is written from, so a drifted doc silently
  ships a broken client.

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

- ~~Web UI~~ — shipped 12.09.2026, see the change log below
- Continuous scanning + scheduled re-scans
- CI/CD integration (GitHub checks / PR annotations)
- Automated remediation suggestions (PR fixes)
- Multi-language support beyond Python
- API & web-application analysis

---

## 7) Non-Negotiables

- No destructive testing in v1.
- Secrets must never be stored unmasked or sent to AI providers.
- Interface changes require updating this document **and** `docs/api.md`.
- Scanned repository content is data, never instruction. It reaches a model on a
  separate channel with a constrained output schema, and no client renders model
  output as markup.

---

## 8) Change Log

- **Web UI shipped** (12.09.2026): new repo
  [`vemirix-frontend`](https://github.com/Holmsbergsviti/vemirix-frontend) —
  Next.js 15 + TypeScript + Tailwind v4. Marketing site plus a dashboard
  covering auth, workspaces, repo linking, scan runs with live polling, findings
  triage, PDF download, AI usage and settings. Runs from fixtures in demo mode
  with no backend.

  **Interface changes recorded in the same pass.** `docs/api.md` had drifted
  from the code and was rewritten against the endpoint modules. Corrections:
  scan statuses are `queued → running → succeeded | failed | cancelled` (not
  `pending`/`completed`); `/auth/login`, `/auth/register` and the GitHub
  callback all return `AuthResponse` (`{user, tokens, is_new}`), not a bare
  token pair; `/auth/github/authorize` returns `{url, state}` as JSON rather
  than redirecting; `/auth/logout` does **not** invalidate the refresh token;
  `RepoOut` uses `is_private` and carries `description` but no timestamps or
  last-scan fields; GitHub repos have no nested `owner`; the member-invite body
  field is `user_email`; the usage summary is a flat `by_task` list with no cost
  figure; and the scan-history endpoint returns a reduced scan shape distinct
  from `GET /scans/{id}`.

  Two API cleanups deferred to v1.x and tracked in `ROADMAP.md`: a `last_scan`
  embed on `RepoOut` to remove the dashboard's N+1, and renaming the reduced
  `ScanJobOut` in `repos.py` so two different shapes stop sharing one name.
- **v1 completed & hardened** (07.09.2026): full end-to-end pipeline verified; Alembic migration
  brought in sync with the ORM models; scan pipeline count write-back, dev seed, and engine
  configuration fixed; lint cleaned; test suite and CI added; security self-review documented
  in [`SECURITY.md`](SECURITY.md).
- Project transitioned to a single maintainer (Vlad).
- v1 created: (02.03.2026)
