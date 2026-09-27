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

- **Passive inspection of the running deployment** (27.09.2026). A repository
  can be pointed at the site it runs on, and one scan now covers both. The two
  halves answer the same question from opposite ends: the code says the cookie
  is set with SameSite, the deployment says it is not.

  **The design decision worth knowing:** web findings are `RawFinding`s like
  any other, so they flow through normalization, the risk score, the PDF and
  the UI without any of those learning that a network was involved. One scan,
  one score, one report. `Repo.deployed_url` (migration `0005`) and about
  ninety lines in the worker were the whole integration.

  **Gated, and re-gated.** Setting the URL requires the hostname to be verified
  for that workspace; it is verified *again* before every scan. When
  verification has lapsed the scan emits an `info` finding saying the
  deployment was not examined, because a user who configured a URL and sees no
  web findings must be able to tell *nothing wrong* from *never looked*.

  **Passive means passive.** Every request is one a browser makes anyway. No
  payloads, no injected parameters, nothing that could make the application
  misbehave. 16 requests, identifying as `Vemirix-Scanner` with a contact URL.

  **The check that makes it credible.** A 200 for `/.env` does not mean `/.env`
  exists — a single-page app answers 200 with its index for every path, and a
  scanner that does not know this reports a dozen critical exposures on every
  React site it meets. Vemirix asks for a path that cannot exist first; if that
  answers 200, probing is abandoned and the scan says so. Where it does
  proceed, the response has to *look like the file it claims to be*. This is
  the same discipline as the credential work: do not report what you cannot
  distinguish.

  And the body of an exposed `/.env` is never stored. The finding exists
  because the file holds credentials; putting them in the evidence would copy
  the exposure into our own database and PDF.

  Also: the `RepoOut` constructor had been written out three times, which is
  how `deployed_url` would have appeared on one endpoint and gone missing from
  the others. One builder now.

  261 tests green.

- **Domain ownership verification, and an SSRF-safe fetcher** (23.09.2026).
  The gate that has to exist before Vemirix sends a single packet to a host a
  customer named. Code scanning is authorised by GitHub; a hostname is
  authorised by nobody.

  **`app/services/web/safe_http.py`** is now the only place the product fetches
  a customer-supplied URL, and it denies by default: http/https only, ports 80
  and 443 only, no credentials in the URL, every resolved address checked for
  public routability (v4 and v6, including the IPv4-mapped form), a host
  resolving to both public and private addresses refused outright, redirects
  followed by hand and re-validated at each hop, and **the connection pinned to
  the validated address** with Host and SNI set to the original name so DNS
  rebinding cannot swap the target after the check. 36 tests, each one an
  attack that has been used against a scanner before — `169.254.169.254`,
  `::ffff:127.0.0.1`, a 302 into the metadata endpoint, split-horizon DNS.

  **`verified_domains`** (migration `0004`) records proof of control. Two
  methods, the same ones Let's Encrypt and Search Console use: a TXT record at
  `_vemirix-challenge.<host>`, or the token served at
  `/.well-known/vemirix-challenge.txt`. DNS is tried first because control of
  the zone is the stronger claim.

  Details that matter: the HTTP check requires the body to **equal** the token
  rather than contain it, because a single-page app answers 200 with its index
  for every path and a "contains" check would verify every SPA on the internet.
  Challenges are idempotent, so asking twice does not rotate a token the
  customer may already have published. Verification **expires after 30 days**
  and is re-checked before any scan that needs it — domains change hands, and a
  pass from two months ago is evidence about two months ago.

  It fails closed, and the tests that matter are the ones proving it: unknown
  host refused, issued-but-unpassed challenge refused, stale pass re-checked and
  refused, and one workspace's verification useless to another.

  235 tests green. Passive checks — headers, TLS, cookie flags, exposed
  `/.git` and `/.env` — build on this next.

- **Secrets and dependencies now work in any language** (22.09.2026). Static
  analysis stays Python-only, and a scan now says so instead of returning
  nothing for the rest.

  **Secrets was never language-specific** — an AWS key looks the same in Go as
  in Python. It was Python-flavoured because its *file extension list* was, so
  a JavaScript repository with a committed Stripe key reported nothing at all.
  Widened to ~60 extensions; the assignment rule learned `:=` (Go), `=>` (Ruby)
  and `"key": "value"` (JSON/TS); and test-file conventions are now recognised
  per language — `config_test.go`, `billing.test.ts`, `user_spec.rb`,
  `UserTest.java`, `testdata/`. A scanner that only knows `test_x.py` reports a
  Go fixture as a critical leak.

  **Dependencies** grew a shared ecosystem registry (`app/scanners/ecosystems.py`)
  covering npm (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`), Go
  (`go.mod`, `go.sum`), RubyGems, Maven, Cargo, NuGet, Packagist and Pipenv
  alongside PyPI. Go versions are normalised — go.mod writes `v1.9.1`, OSV
  records `1.7.7`, and querying with the prefix matches nothing, which in a
  vulnerability scanner reads as "you are fine".

  **New corpus cases for JavaScript and Go**, because the eval corpus is
  per-language and precision measured on Python says nothing about TypeScript.
  It earned its keep immediately: the extension-list edit silently failed to
  apply and the corpus reported 0/5 on the new cases within seconds.

  **The precision finding that matters.** Scanning every package installed in
  this project produced **6,910 findings, of which 6,561 came from one rule** —
  `token = "..."` firing on things like
  `REVISION_SCRIPT_TOKEN = "REVISION_SCRIPT_FILENAME"`. 95% of the output,
  essentially all wrong, and the curated corpus could never have found it: the
  shape only appears at the scale of real libraries.

  Fixed by judging the *value* rather than the name — a name like
  `STRIPE_SECRET_KEY` is exactly what a real credential is called, so it cannot
  discriminate. Plus two smaller classes: a PEM header inside a string literal
  is how every library that *parses* PEM declares it (26 findings against
  `cryptography`, `rsa`, `ecdsa`), and `AKIA` + 16 uppercase characters occurs
  by chance inside base64 font data.

  **6,910 → 455, with zero criticals**, while the corpus stayed at 100%
  precision and 100% recall and 175 tests pass. Worth recording as a method:
  a benchmark and a large body of real code answer different questions, and
  this product needs both.

- **PDF reports fixed: rendered on demand instead of stored** (22.09.2026).
  Report downloads had never worked in production, for every scan ever run.

  **Why.** The worker rendered the PDF at the end of each scan and wrote it to
  `clone_base_dir/reports/` — its own container's disk. The API, a separate
  Railway service with a separate filesystem, then looked for that path, did
  not find it, and returned "PDF file not found on disk." `STORAGE_BACKEND=local`
  cannot work across two services; it only ever worked on a laptop running both.

  **Why nothing caught it.** The unit tests for rendering passed, and the unit
  tests for storage passed. Neither crossed the boundary the bug lived on. The
  failure was also swallowed: PDF generation sat inside a `try/except` that
  logged and moved on, so a broken feature looked like a working scan.

  **The fix removes the storage rather than repairing it.** A report is a pure
  function of a scan and its findings, both in Postgres, and the API image
  already has WeasyPrint and the template. It now renders on request, in a
  threadpool so a ~0.75s render does not block the event loop. Nothing is
  stored, so nothing can be missing, lost to a redeploy, or stale after a
  finding is suppressed — and the scan path no longer renders a PDF on every
  scan that nobody downloads. Object storage stays supported and is now what it
  should always have been: an optimisation for volume, not a requirement.

  Four endpoint tests cover it, including one that asserts a download works
  with nothing on disk and one with a stale `pdf_path` left over from the old
  behaviour.

  Also: `_risk_label` in the report service was a third copy of the band
  thresholds, beside `app/ai/risk_score.py` and the frontend's `severity.ts`.
  It now calls the canonical one, with a test that they agree — a band on a PDF
  disagreeing with the UI is the kind of thing nobody reports and everybody
  notices. And `libharfbuzz-subset0` is now in the Dockerfile, because
  WeasyPrint warns it will be required and a report that stops rendering after
  an unrelated base-image bump is an expensive way to learn that.

- **GitHub OAuth tokens encrypted at rest** (21.09.2026). `github_identities.access_token`
  held raw tokens as plaintext `Text`. Those carry `repo` scope, so the column
  was read access to every private repository every connected user had linked —
  recoverable from any database dump, backup or replica. In a product whose job
  is telling people not to leave credentials lying around.

  **The fix is a column type, not a helper function.** `EncryptedText` in
  `app/core/crypto.py` encrypts on write and decrypts on read, so
  `identity.access_token = token` stores ciphertext whether or not whoever
  wrote that line knew the module existed. This class of bug recurs precisely
  because the usual fix depends on everybody remembering; putting it in the
  column removes the opportunity to forget. Fernet via `MultiFernet` — first
  key in `ENCRYPTION_KEYS` encrypts, all are tried on read, which is what makes
  rotation possible without downtime.

  **Fails closed.** No key configured means writing a secret raises rather than
  falling back to plaintext, because a silent fallback is how the original
  problem quietly returns on a misconfigured deployment. Reads of legacy
  plaintext still work, so a part-migrated database survives a rolling deploy.

  **Migration `0003`** converts existing rows, skips already-encrypted ones so
  it is idempotent, needs no key on an empty database (CI, fresh deploys), and
  **fails if it finds plaintext it cannot convert** rather than reporting
  success over live credentials left in the clear. Three tests cover exactly
  those three cases, driving real `alembic upgrade` runs.

  **Scope, stated honestly.** This protects a leaked dump — the realistic
  exposure. It does not protect against an attacker who already has the running
  process, since the key sits in its environment beside the database
  credentials. There is no KMS in this deployment; moving to one means changing
  `_keyring()` and nothing else. Written down in `SECURITY.md` rather than
  implied.

  **Operational note:** `ENCRYPTION_KEYS` must be set on the API *and* the
  worker before deploying, or the migration — and the deploy — fails. In
  `DEPLOY.md`.

  Also: the backend test suite now runs locally for the first time. It never
  had, because the dev VM has Python 3.10 and the project requires 3.11, which
  is why six of eleven test files went unverified for three days. 122 tests,
  green.

- **Dependency scanning made real** (20.09.2026). Prompted by a live scan that
  correctly surfaced CVE-2026-28684 in python-dotenv — which proved the OSV
  integration works end to end, and on inspection proved two things around it
  did not.

  **Severity was never computed.** OSV reports severity as a CVSS *vector
  string*; `_extract_cvss()` called `float()` on it, which raises every time.
  So `cvss_score` was always null and **every dependency advisory fell back to
  `medium`** — a CVSS 9.8 unauthenticated RCE ranked level with a 4.1
  information leak. New `app/scanners/cvss.py` implements the v3.0/v3.1
  base-score formula (no dependency; the formula is fixed), checked against
  eight published vectors. Falls back to the GitHub advisory label for CVSS
  v4-only advisories, and states in the finding when a severity was defaulted.

  The unit test did not catch this because its fixture asserted
  `{"score": "7.5"}`. It encoded the same wrong belief as the code, so it
  confirmed the bug rather than finding it. `tests/test_deps.py` now uses a real
  OSV response body. **Fixtures for an external API should come from that API.**

  **Only `==` pins were visible.** Both manifest parsers required an exact pin,
  so ranges and lockfile-resolved dependencies were invisible — and silence read
  as safety. This repository declares 34 dependencies as `>=` with no lockfile
  and had therefore **never had a single one checked**. Lockfiles (`uv.lock`,
  `poetry.lock`, `pdm.lock`, `Pipfile.lock`) are now read as authoritative;
  Poetry's `[tool.poetry]` table and optional-dependency groups are parsed; and
  anything still unresolved produces an explicit finding naming the packages
  rather than an empty report.

  Follow-up for this repo specifically: commit a lockfile, or those 34 stay
  unscanned.

- **Secrets audit of this repository** (20.09.2026). Working tree, all 34
  commits / 451 historical blobs, `.env.example` and `.gitignore` checked. **No
  real credentials, current or historical.** `.env` is ignored and was never
  committed; `.env.example` holds only placeholders. What a live scan flagged
  was `evals/corpus/` — the planted fixtures — which are real-*format* values
  public on GitHub until `fix/scanner-signal-quality` lands.

  Noted while doing it: **the scanners clone `--depth=1`, so Vemirix cannot see
  git history at all.** A credential committed and later removed is invisible to
  it, which is the single most common way secrets stay exposed. The audit above
  had to be done by hand for exactly that reason. Tracked in `ROADMAP.md`.

- **Risk score recalibrated; score_version added** (20.09.2026). The score is
  the entire free tier, so what it says about a repository had to be decided
  deliberately rather than inherited. `app/ai/risk_score.py` carries the full
  reasoning; the short version:

  **What was wrong.** A weighted sum divided by a fixed ceiling of 40, then
  clipped. Two criticals reached 46.25, so **every repository with two
  criticals — or five highs, or enough lint — scored exactly 100**, and so did
  one with two hundred findings. Measured against real packages it rated
  Pygments, a syntax highlighter, at **97/Critical** on the strength of nine
  medium lint notes. The confidence adjustment was a step at mean < 0.7 that
  could never fire while every finding reported 0.80.

  **What replaced it.** Per-finding points scaled by confidence, per-bucket
  decay so volume cannot impersonate severity, mapped through `1 - e^(-raw/k)`
  so nothing clips. Constants chosen by scoring real packages and synthetic
  repositories under four candidate shapes — raising the old ceiling alone was
  measured and rejected, because it put one leaked live credential at 20/Low.

  **The anchors are the specification**, asserted by `tests/test_risk_score.py`:
  nothing found 0; one lint nit 1; 25 medium + 60 low 17; one SQL injection 48;
  one leaked live credential 81; two 95. Real packages: Pygments 60, Bandit 42,
  rich 9, stevedore 5. This repository: 97 → 2.

  **A limit stated rather than hidden.** With one critical at 81, nineteen
  points remain for everything worse, so from about four criticals up the score
  reads 99-100 and stops resolving. The score moves on the *last mile* — 1 → 0
  is the whole scale — which is right for credentials but means **the score is
  the wrong place to read bulk remediation progress**. That belongs in the
  counts and the scan-over-scan delta. Documented in the module and on the API.

  **`score_version` (migration `0002`)** on `scan_jobs`, exposed on both scan
  shapes including the history endpoint, which is exactly where a trend chart
  would otherwise join two formulas and draw a cliff that looks like a security
  event. NULL means "scored before versioning"; backfilling a 1 would assert
  something about rows nobody recomputed.

  **Client and fixtures brought in line.** Demo scans carried scores the formula
  cannot produce (74, 81, 41, 8); the marketing site promised a 88 → 74
  remediation arc that v2 cannot generate for a repository with a committed key.
  Both corrected. One demo finding claimed CVSS 9.1 for an availability-only
  crash — that vector scores 7.5, and the deps scanner derives severity from
  CVSS, so 9.1 was asserting a Critical the description did not support.

- **Signal quality: masking, confidence, exclusions** (20.09.2026). Prompted by
  the first real scan of this repository, which scored **100 / CRITICAL** — on
  findings that were, almost without exception, the deliberately-planted
  fixtures in `evals/corpus/`. Five fixes, all measured against the eval
  harness. New policy doc: [`docs/scanning.md`](docs/scanning.md).

  **1. Credential evidence was stored in clear text.** `_mask_evidence()` in
  `app/scanners/normalize.py` returned early unless `category == "secrets"`.
  Bandit's hardcoded-password checks (B105/B106/B107) are filed under `auth`,
  so their evidence — the raw source line, password included — was written to
  Postgres and rendered in the UI unmasked. Masking is now unconditional across
  every category. This was the most serious defect of the five: it meant
  Vemirix would have persisted its customers' plaintext credentials.

  **2. Every finding reported confidence 0.80.** `_map_confidence()` had zero
  call sites; `normalize()` copied `RawFinding.confidence`, which is the
  dataclass default, and discarded `extra["confidence"]` where every scanner
  puts its actual judgement. Now wired: findings carry 0.95 / 0.75 / 0.55.
  Recorded in `docs/api.md` — a client treating 0.80 as meaningful was reading
  a constant.

  **3. `.vemirixignore`.** Gitignore-subset exclusion file, read once per scan
  in `app/scanners/base.py` and honoured by all three scanners (translated to
  `--exclude` for Bandit, then re-checked, so our rules stay authoritative).
  Ships with a built-in default list for vendored code, virtualenvs and build
  output. This repository now has one, listing `/evals/corpus/`.

  **4. Secrets precision.** Four independent non-live signals (documented
  example value, structurally-not-live value, non-production path, placeholder
  identifier): two suppress, one caps severity at `low` and states the reason
  in the finding. An exact match against a published example (`AKIAIOSFODNN7EXAMPLE`)
  suppresses on its own, because that is proof rather than a heuristic. The
  entropy detector gained two structural gates. `.pem`, `.key`, `id_rsa` and
  friends are now scanned at all — a committed private key was previously
  invisible. Per-line collapsing keeps the most specific detector, so one
  credential is one finding.

  **5. Bandit checks that punish correct code.** B603 fires on
  `subprocess.run([...])`, the secure form; B607 is PATH hygiene on the same
  line; B105–107 duplicate the secrets scanner with worse information.
  All skipped, each with its reason in `_SKIP_TESTS`. B608 re-rated
  medium → high, B113 medium → low.

  **Measured, not asserted.** Corpus: precision 56.2% → 100%, recall
  90.0% → 100%, F1 69.2% → 100%, duplicates 5 → 0, reports-per-issue
  2.33 → 1.00. A perfect score means the corpus has stopped discriminating, so
  it was also checked against 14MB of mature third-party code (pygments, rich,
  bandit, stevedore): **0 secrets findings, 0 credential false positives**,
  down from 3. The two entropy false positives and one B105 false positive
  found there were reduced into new corpus cases, labelled with their
  provenance. A recall smoke test plants randomly-generated credentials in all
  nine supported formats plus a PEM block: 10/10 detected, one finding each.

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
