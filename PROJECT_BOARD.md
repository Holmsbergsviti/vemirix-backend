# Vemirix Team Contract (Vlad ↔ Maks)

This document defines **ownership, responsibilities, files/folders, deadlines, and sync rules**
so Vlad and Maks can work asynchronously without constant calls.

---

## 1) Mission

Build **Vemirix v1**: a browser-based SaaS that scans **Python GitHub repos** (public & private),
produces **high-confidence findings**, a **0–100 risk score**, a **prioritized fix plan**, and a **PDF report**.

Primary early user: **Python dev teams**.
Long-term: expand to more languages, continuous scanning, CI/CD, PR fixes.

---

## 2) Ownership Summary (Global)

### Vlad — Intelligence / Security Engine (Core IP)
Owns everything that decides:
- what is a vulnerability
- severity + confidence
- deduplication + prioritization
- fix plan + executive summary logic
- risk score algorithm
- scanner modules (Python)

### Maks — Platform / SaaS System
Owns everything that makes the product run:
- auth + sessions
- workspaces/orgs + roles + invites
- GitHub OAuth integration + repo linking
- job queue + workers + sandbox orchestration
- database models + migrations
- PDF rendering + report download
- deployment + reliability

---

## 3) File/Folder Ownership (No-Conflict Rules)

### Vlad edits (primary ownership)
- `app/scanners/**`
- `app/scanners/python/**`
- `app/scanners/normalize.py`
- `app/ai/**`
- `app/ai/engine.py`
- `app/ai/risk_score.py`
- `app/ai/tasks/**`
- `app/ai/knowledge/**`
- `tests/**` (scanner/AI focused tests & fixtures)
- `docs/architecture.md` (sections about scanners/AI only)

### Maks edits (primary ownership)
- `app/api/**`
- `app/api/v1/**`
- `app/api/v1/endpoints/**`
- `app/services/**` (except if explicitly marked AI-owned)
- `app/models/**` (except if explicitly marked AI-owned)
- `app/workers/**`
- `app/db/**` and migrations
- `app/templates/**` (PDF layout + styling)
- `scripts/**`
- `docker-compose.yml`, `Dockerfile`, `Makefile`
- deployment configs (staging/prod)

### Shared / integration boundary files (touch carefully)
Only one person changes at a time; the other reviews.
- `app/services/scan_service.py`
- `app/workers/tasks.py`
- `app/models/finding.py` (Vlad defines schema; Maks enforces storage)
- `docs/api.md` (only if needed, keep minimal)

---

## 4) Working Style (Asynchronous)

### Weekly routine (no constant calls)
- Each Sunday (or any consistent day), each founder posts a short update:
  - What shipped this week
  - What’s next
  - What’s blocked (if anything)

### Calls only when needed
A call is required only for:
- changing shared interfaces (e.g., finding format, scan job flow, report structure)
- integration milestones (end of Month 2 and Month 3)
Otherwise async messages are enough.

### Branch/PR rules
- Work on feature branches
- Small PRs (1–3 days of work max)
- The other founder reviews and approves before merge
- No direct commits to `main`

---

## 5) Timeline & Deliverables (4–5 months)

> Dates are “relative months” from project start.
> Each task includes what “done” means.

---

# Month 1 — Foundations (Weeks 1–4)

## Vlad deliverables
### M1-V1: Define Finding Schema (Week 1)
Done when:
- documented structure of a finding (severity, confidence, location, evidence, remediation)
- included masking rules for secrets
- represented as a Pydantic model for validation

### M1-V2: Risk Score Design (Week 1–2)
Done when:
- score 0–100 function exists
- includes severity weights + confidence scaling
- outputs a breakdown (top contributing factors)

### M1-V3: AI Engine Skeleton + Mock Data (Week 2–3)
Done when:
- AI engine can accept mock findings and return:
  - prioritized list
  - fix plan skeleton
  - summary skeleton
- mock dataset exists for testing (20–50 sample findings)

### M1-V4: Normalization Strategy (Week 3–4)
Done when:
- rules exist for converting raw scanner output to finding schema
- dedupe fingerprint approach defined

## Maks deliverables
### M1-M1: Auth System (Week 1–3)
Done when:
- GitHub OAuth login works
- email/password login works
- sessions persist + logout works
- passwords hashed securely

### M1-M2: Personal Workspace + Org Upgrade + Roles (Week 2–4)
Done when:
- personal workspace auto-created
- org creation/upgrade supported
- roles supported (Owner/Admin/Member/Viewer)
- invites limited to Owner/Admin

### M1-M3: GitHub Connection Flow (Week 3–4)
Done when:
- org can connect GitHub
- repo list is retrievable
- repo can be “attached” to org (no scanning yet)

---

# Month 2 — Scan Infrastructure (Weeks 5–8)

## Vlad deliverables
### M2-V1: Secrets Scanner (Week 5–6)
Done when:
- scans repo files for key/token patterns
- returns file/line + masked evidence
- produces low-noise output

### M2-V2: Dependency Scanner (Week 6–7)
Done when:
- reads requirements.txt and/or pyproject dependencies
- flags known vulnerable versions (basic)
- suggests upgrades

### M2-V3: Basic Python SAST (Week 7–8)
Done when:
- detects a small set of high-confidence insecure patterns
- returns actionable findings (not noisy)

## Maks deliverables
### M2-M1: Job Queue + Worker Skeleton (Week 5–6)
Done when:
- scan job created in API
- worker picks it up and runs a placeholder task
- status updates: queued → running → succeeded/failed

### M2-M2: Repo Clone in Worker Sandbox (Week 6–8)
Done when:
- worker securely clones attached repo using GitHub token
- commit hash stored for reproducibility
- artifacts/logs stored safely

---

# Month 3 — End-to-End Pipeline (Weeks 9–12)

## Vlad deliverables
### M3-V1: Normalization Layer Implementation (Week 9–10)
Done when:
- raw scanner outputs become valid Findings
- fingerprints created for dedupe
- secrets masked consistently

### M3-V2: Dedupe + Prioritization + Fix Plan v1 (Week 10–12)
Done when:
- repeated findings are merged
- ordering is sensible (secrets first, critical deps next, etc.)
- fix plan has steps + verification

## Maks deliverables
### M3-M1: Persist Findings + Scan History (Week 9–10)
Done when:
- findings saved to DB per job
- scan history list per repo exists

### M3-M2: Full Integration (Week 10–12)
Done when:
- clicking “Scan” runs scanners in worker
- results appear in API endpoints
- failures are reported cleanly

---

# Month 4 — PDF Reporting + AI Polish (Weeks 13–16)

## Vlad deliverables
### M4-V1: Executive Summary + Explanation Quality (Week 13–16)
Done when:
- summary is concise, credible
- remediation steps are clear and safe
- noise is reduced further

## Maks deliverables
### M4-M1: PDF Report Generation (Week 13–15)
Done when:
- HTML template renders report JSON
- PDF is generated and stored
- secure download endpoint works

### M4-M2: Audit Logging + Robust Errors (Week 14–16)
Done when:
- key actions logged (connect GitHub, run scan, download report)
- retry/timeout behavior is sane
- error messages are safe and useful

---

# Month 5 — Beta + Hardening (Weeks 17–20)

## Vlad deliverables
### M5-V1: Benchmarks + Tuning (Week 17–20)
Done when:
- benchmark repos exist
- false positives tracked
- scoring/prioritization tuned based on tests

## Maks deliverables
### M5-M1: Deployment + Monitoring (Week 17–20)
Done when:
- staging/prod environment exists
- basic monitoring/logging in place
- backups for DB
- stable onboarding flow

---

## 6) Non-Negotiables
- No destructive testing in v1
- Secrets must never be stored unmasked or sent to AI providers
- PRs must be reviewed by the other founder before merge
- Interface changes require updating this document

---

## 7) Change Log
- v1 created: (02.03.2026)
