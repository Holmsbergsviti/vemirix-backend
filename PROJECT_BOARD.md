# Vemirix Project Board (4–5 Month Plan)

This file is the **source of truth** for the GitHub Projects board.
Create a GitHub Project named **"Vemirix v1"** and mirror the columns/cards below.

Owners:
- **Vlad** = Intelligence (scanners, normalization, AI engine, scoring, benchmarks)
- **Maks** = Platform (auth, orgs, GitHub integration, workers, DB, PDF, deploy)

---

## Columns (in this exact order)

1. **Backlog**
2. **Ready**
3. **In Progress**
4. **Review**
5. **Blocked**
6. **Done**

Rules:
- Only **Owner of the area** moves a card into **Done**
- Anything touching shared interfaces goes through **Review**
- If a task is blocked > 48h, add a comment explaining why

---

# Month 1 — Foundations

## Vlad (Intelligence)
### [V] Define Finding Schema (v1)
**Goal:** final canonical finding structure (severity/confidence/location/evidence/remediation).  
**Done when:** Pydantic model exists + doc examples; secrets masking rules included.

### [V] Risk Score Algorithm (0–100) + Breakdown
**Goal:** consistent scoring with explanation of top contributors.  
**Done when:** function returns `(score, breakdown)` for a list of findings.

### [V] AI Engine Skeleton + Mock Findings Dataset
**Goal:** engine can consume mock findings and output prioritized list + fix plan skeleton + summary skeleton.  
**Done when:** fixtures exist (20–50 realistic findings) + basic tests pass.

### [V] Normalization Strategy (rules + fingerprints)
**Goal:** define how raw outputs become canonical findings and how dedupe fingerprints are built.  
**Done when:** documented + normalization stubs exist.

## Maks (Platform)
### [M] Auth: GitHub OAuth + Email/Password
**Goal:** users can sign up/login/logout reliably.  
**Done when:** GitHub OAuth flow works; email login works; secure hashing; sessions persist.

### [M] Personal Workspace + Org Upgrade + Roles + Invites
**Goal:** account model for teams.  
**Done when:** personal workspace auto-created; org creation/upgrade; roles; invite restricted to Owner/Admin.

### [M] GitHub Connect + Repo Attach Flow
**Goal:** org connects GitHub; user selects repos to attach.  
**Done when:** repo listing works and attached repos are saved under org.

---

# Month 2 — Scan Infrastructure

## Vlad
### [V] Python Secrets Scanner (high confidence, masked evidence)
**Done when:** detects common key/token patterns; returns file/line; never stores full secrets.

### [V] Python Dependency Scanner (requirements/pyproject)
**Done when:** parses deps; flags vulnerable versions (basic); suggests upgrade version.

### [V] Basic Python SAST (high-confidence patterns only)
**Done when:** catches a small set of real patterns; low noise; produces actionable findings.

## Maks
### [M] Job Queue + Worker Skeleton (queued→running→done)
**Done when:** API creates job; worker executes placeholder; status updates stored.

### [M] Repo Clone in Worker Sandbox (secure, reproducible)
**Done when:** worker clones attached repo using token; commit hash recorded; logs captured safely.

---

# Month 3 — End-to-End Pipeline

## Vlad
### [V] Normalization Implementation (raw→canonical findings)
**Done when:** raw outputs converted to canonical schema; fingerprints stable; masking enforced.

### [V] Dedupe + Prioritization + Fix Plan v1
**Done when:** repeated issues merged; ordering makes sense; fix steps include verification checklist.

## Maks
### [M] Persist Findings + Scan History per Repo
**Done when:** findings stored per job; scan history endpoint works.

### [M] Full Pipeline Integration (click scan → results appear)
**Done when:** scan triggers worker scanners; normalized + AI results stored; errors handled cleanly.

---

# Month 4 — PDF + AI Polish

## Vlad
### [V] Executive Summary + Explanation Quality Pass
**Done when:** summaries are short/credible; remediation safe; noise reduced further.

## Maks
### [M] PDF Generation Pipeline (HTML→PDF) + Download Endpoint
**Done when:** PDF renders from report JSON; stored; downloadable with auth checks.

### [M] Audit Logs + Robust Error Handling + Retries
**Done when:** key actions logged; retry/backoff works; user-facing errors are safe and useful.

---

# Month 5 — Beta + Hardening + Launch Readiness

## Vlad
### [V] Benchmarks + Tuning (false positives, scoring stability)
**Done when:** benchmark repos exist; tuning loop; scoring consistent; FP tracked.

## Maks
### [M] Deployment (staging/prod) + Monitoring + Backups
**Done when:** SaaS is reachable; logs/monitoring; DB backups; stable onboarding.

### [M] VMK Metering (AI usage records)
**Done when:** each AI call is recorded (metadata only); per-org usage aggregation available.

---

## Notes
- Shared boundary files require review by both founders:
  - `app/models/finding.py`
  - `app/services/scan_service.py`
  - `app/workers/tasks.py`
- If any interface changes, update `docs/team_contract.md` before merge.