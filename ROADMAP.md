# Vemirix Roadmap

**Vision:** evolve Vemirix from a static security scanner into an **autonomous
security agent** — a system that reasons over a codebase (and, later, a running
target) the way a skilled security engineer would: finding real issues, cutting
noise, explaining risk in context, proposing and applying fixes, and — only ever
with explicit authorization — validating them through controlled dynamic testing.

The engine is a **ready LLM** (OpenAI / Anthropic today, model-agnostic by design);
the *agent* — the tools, planning, memory, and guardrails around that model — is
Vemirix's own IP.

---

## Repositories

| Repo | Contents | Deploy target |
|---|---|---|
| `vemirix-backend` | FastAPI API, ARQ worker, scanners, AI layer, PDF reports | Railway / Render |
| [`vemirix-frontend`](https://github.com/Holmsbergsviti/vemirix-frontend) | Next.js web app — marketing site + product dashboard | Vercel |

Split deliberately: independent deploys, separate CI, separate dependency trees.
[`docs/api.md`](docs/api.md) is the contract between them, and the frontend's
`src/lib/api/types.ts` mirrors it.

---

## Guiding principles

1. **Signal over noise.** Every release should raise precision (fewer false positives) before it adds surface area. A tool developers mute has failed.
2. **Authorization-first.** Vemirix acts only on assets the user is verified to own or has explicit written permission to test. This is a hard gate, not a setting.
3. **Human-in-the-loop for anything active.** Reading, analyzing, and proposing are automatable; changing code or touching a live system requires human approval.
4. **Defensive by default.** Destructive or exploitative actions are opt-in, scoped, isolated, reversible, and fully audited — never the default path.
5. **Model-agnostic.** The reasoning model is swappable; capabilities must never depend on a single vendor.

---

## Phase v1 — Foundations ✅ (shipped)

The static-analysis SaaS, live in production:

- GitHub OAuth + email/password auth; personal & org workspaces with roles.
- Repo linking; async scan jobs (Redis/ARQ worker) with sandboxed clone.
- Scanners: secrets (regex + entropy), dependencies (OSV/CVE), Python SAST (Bandit).
- Normalization + fingerprint dedupe; deterministic 0–100 risk score.
- Optional AI layer: executive summary, per-finding explanations, fix plan.
- PDF reporting (WeasyPrint) + local/S3/R2 storage.
- Test suite, CI, and a migration-vs-models drift guard.

---

## Phase v1.5 — Web UI ✅ (shipped 12.09.2026)

[`vemirix-frontend`](https://github.com/Holmsbergsviti/vemirix-frontend) —
Next.js 15 (App Router) + TypeScript + Tailwind v4, dark security-console theme.
Previously listed under Phase v5; pulled forward because an API-only product is
unshowable.

**Marketing site (static):** landing, how-it-works (the six-stage pipeline, plus
a section on where the agent fits and where it does not), pricing with an honest
FAQ, security posture including *stated known limitations*, and an API reference.

**Dashboard (client-rendered, auth-guarded):** email/password and GitHub OAuth
sign-in · workspace switcher · repository list, attach-from-GitHub and detach ·
scan launch with live polling and a stage indicator · **findings triage** with
severity/category/search filters and a keyboard-driven detail drawer (`j`/`k`/
`Esc`) · PDF report download · AI usage · settings and members.

Runs with zero configuration in a demo mode backed by fixtures, so the product
is demonstrable and deployable before the API is public.

**Contract corrections made while building it.** `docs/api.md` had drifted from
the code in several places; the code won and the doc was rewritten. Worth
knowing because anything written against the old doc is wrong:

| Documented | Actual |
|---|---|
| statuses `pending` → `completed` | **`queued` → `running` → `succeeded`** \| `failed` \| `cancelled` |
| `/auth/login` returns a token pair | returns `AuthResponse` — `{ user, tokens, is_new }` |
| `/auth/github/authorize` redirects | returns `{ url, state }` as JSON; the client navigates |
| `/auth/logout` invalidates the refresh token | it does (since 28.10.2026), plus `/auth/logout-all` |
| repo field `private`, has `created_at` | **`is_private`**, plus `description`; no timestamps, no last-scan fields |
| GitHub repos have `owner.login` | no owner object — split it out of `full_name` |
| invite body `email` | **`user_email`**; role is `admin` \| `member` only |
| usage has `by_provider` and `total_cost_usd` | flat `by_task` list of (provider, task); **no cost field** |
| scan history = the full scan shape | a **reduced** shape: no `repo_id`, `mode`, `started_at`, `finished_at` or medium/low/info counts |

Two of these are worth fixing in the API rather than absorbing in the client:

- [x] **`RepoOut` has no last-scan information** (09.12.2026): `GET /repos`
  now embeds `latest_scan`, `scanning` and a `trend`, so lists make one request.
- [ ] **Two different `ScanJobOut` classes** exist under the same name, in
  `scans.py` and `repos.py`. Renaming the reduced one `ScanJobSummaryOut` would
  stop it reading as an accident.

---

## Phase v1.x — Hardening & Signal (near-term)

Small, high-leverage improvements on the existing base.

- [x] **Cut SAST noise** — exclude tests/vendored code from Bandit.
- [x] **Signal quality pass** (20.09.2026) — unconditional evidence masking,
      confidence wired through, `.vemirixignore`, non-live credential signals,
      CVSS vectors parsed, lockfile-aware dependency resolution, risk score
      recalibrated. See `docs/scanning.md` and `app/ai/risk_score.py`.
- [x] **Scan git history, not just the checkout** (13.10.2026) — the clone
      fetches a plan-sized window (`max_history_commits`) and
      `app/scanners/history.py` reports credentials removed from the code but
      still in old commits, one finding per value. See `docs/scanning.md`.
      Original note: the worker cloned with
      `--depth=1`, so the scanners only ever see the tip. A credential that was
      committed and later removed is still exposed — it is reachable in every
      existing clone via `git log -p`, and it is the single most common way
      secrets stay live after someone "deleted" them. Vemirix is blind to all
      of it, and an audit of this repository's own history had to be done by
      hand for that reason. Needs: a full or windowed clone, blob-level
      deduplication so one secret across forty commits is one finding, and a
      budget so history depth is a plan lever rather than an unbounded cost.
      Arguably the highest-value scanner work outstanding — it is the thing a
      paying user cannot easily do for themselves.
- [x] **Pin this repository's own dependencies** (13.10.2026) — `requirements.txt`
      and `requirements-dev.txt` are hash-locked with `uv pip compile` and are what
      the image and CI install. Vemirix's own deps scanner reads them, so all 109
      resolved packages are now checked. Regenerate with `make lock`.
- [ ] **Activate the AI layer in prod** — provider keys + prompt tuning; cache explanations by fingerprint.
- [ ] **Report delivery** — finish S3/R2 wiring; signed, expiring download links.
- [ ] **Security hardening** (from `SECURITY.md`): ~~encrypt GitHub tokens at rest~~ (done 21.09.2026 — Fernet keyring, `app/core/crypto.py`; KMS-backed envelope encryption remains the upgrade path), ~~JWT revocation list on logout~~ (done 28.10.2026), per-endpoint rate limiting (failed sign-ins done 28.10.2026).
- [x] **Finding lifecycle** — dismissals (false positive / accepted risk) kept per repository and applied to every later scan; scan comparison shows only *new* and *fixed*; and (21.12.2026) **assignment and status**: a finding can be assigned to a workspace member and moved open → in progress → fixed, carried across scans, and reopened if a later default-branch scan still finds it.
- [x] **Secrets + dependencies for 8 language ecosystems** (22.09.2026) — npm, Go,
      RubyGems, Maven, Cargo, NuGet, Packagist alongside PyPI, with per-language
      corpus cases. See `docs/scanning.md`.
- [x] **Static analysis beyond Python** (13.10.2026, extended since): our own rule set
      for JS/TS, Go, Java, Ruby, PHP and C# in `app/scanners/polyglot/`, each with
      eval cases. Original note: the obvious engine is closed off: Semgrep's
      registry rules are licensed so that vendors cannot use them in competing SaaS
      products, and Opengrep forks the engine but not the rules. So this is either
      per-language analysers behind one normaliser (`gosec`, `find-sec-bugs`, ESLint
      security plugins) or our own rule set against a permissive engine. The second
      is slower and the better asset: the engine is a commodity, the rules are the
      product. Either way each language needs its own eval corpus first.
- [ ] **More scanners** — IaC/Dockerfile checks, `.env`/config misconfig, license flags.
- [x] **Quality harness** — `evals/`: labelled cases scored for precision/recall on every CI run, with a baseline that only moves with a stated reason.
- [x] **Scan modes** (14.10.2026) — `quick` (secrets + deps, seconds),
      `standard` (every scanner, no AI, the default) and `deep` (standard + the
      AI agent). The plan caps how much a scan uses; the mode picks what runs.
      Replaces `safe`/`aggressive`, which were stored but never read. Two more
      modes are planned: **PR** (Phase v2, diff-only with a pass/fail check) and
      **live** (Phase v4, dynamic testing of a verified deployment).

---

## Phase v2 — Continuous & Integrated

Move from "scan on demand" to "always watching."

- [x] **GitHub App PR checks** (21.12.2026): every pull request is scanned automatically and gets a "Vemirix" check run with a pass/fail threshold, a summary and inline annotations. Fork PRs are fetched by `refs/pull/N/head` with the installation token.
- [x] **Diff-aware scanning**: the `pr` scan mode reports only what a branch adds against its base.
- [x] **Scheduled rescans** (daily/weekly, 09.12.2026) and a **workspace webhook** for new critical/high findings (Slack/Discord compatible).
- [x] **Trends**: workspace risk over time, per-repo sparkline, scan comparison (new / fixed).
- [ ] **Scan on push** to the default branch (the App already receives the events).
- [ ] **Notifications**: email and a weekly digest.
- [ ] **Mean-time-to-remediation** from the new/fixed history and finding status.

---

## Phase v3 — The Security Agent (core bet)

Turn the current `app/ai` reasoning layer into a true **tool-using agent** built on a
ready LLM. The model plans; Vemirix gives it the tools, the context, and the rails.

**Agent architecture**

```
                ┌──────────────── Guardrails ─────────────────┐
                │  authorization · scope · rate limits · audit │
                └──────────────────────────────────────────────┘
   Ready LLM  ──▶  Planner / orchestrator (plan → act → observe → repeat)
   (swappable)          │
                        ├─ Tools:  run scanner · read file/AST · git blame ·
                        │          CVE/OSV lookup · dependency graph · web search
                        ├─ Knowledge base:  CWE / OWASP / framework-specific rules
                        └─ Memory:  per-repo findings, prior triage, suppressions
```

**Agent capabilities (incremental)**

1. **Triage agent** — correlate raw findings, merge duplicates across scanners, and rank by *real* exploitability in this codebase; the biggest lever on false-positive rate.
2. **Explanation agent** — context-aware "why it matters + attack scenario + fix," grounded strictly in the evidence (never invents CVEs or code).
3. ✅ **Remediation agent** (21.12.2026) — "Fix with AI" drafts the fix, rescans the changed code, and opens a **pull request** with a verification checklist. Human approves the merge — always. Still to do: an eval for fix quality, dependency upgrades.
4. **Q&A agent** — "Is this repo vulnerable to X?", "What changed in our risk since last month?" answered over the repo + findings.
5. **Scan-planning agent** — choose which scanners/depth to run based on the repo's stack and history, instead of running everything every time.

**Foundations this needs:** a typed tool interface, a plan-execute loop with step limits and cost budgets, an **evaluation harness** (agent decisions scored against labeled data), and prompt/version pinning so behavior is reproducible.

**The frontend is already shaped for this,** so wiring the agent should be
additive rather than a redesign:

- `Finding` in `src/lib/api/types.ts` carries optional `agent_verdict`,
  `agent_rationale` and `agent_confidence`. The findings table renders a verdict
  chip when they are present and stays silent when absent — adding them to
  `FindingOut` breaks nothing.
- `/app/agent` already states the intended tool interface and the guardrails,
  and reserves the layout for the run trace: plan → act → observe, with the
  budget spent at each step.
- Model output is rendered through an escaping helper. Repository-derived text
  is attacker-influenced, so prompt injection is treated as a live threat now,
  not a Phase v4 concern.

---

## Phase v4 — Authorized Dynamic & Offensive Testing

Extend from *reading code* to *testing running systems* — the pen-testing direction —
under strict, non-negotiable controls. This phase is gated on the guardrail
infrastructure below being in place **first**.

**Guardrails (built before any active capability)**
- **Proof of authorization** per target: verified asset ownership or uploaded written permission, with a named responsible party. No authorization → no action.
- **Scope allowlist**: explicit hosts/paths/accounts in scope; anything outside is hard-blocked.
- **Non-destructive by default**; any state-changing or exploit-validation step requires per-action human approval and runs against staging/isolated environments.
- **Rate limiting + kill switch** on every active module; full, immutable **audit log** of every action taken.
- **Legal/consent gate** and clear terms; alignment with responsible-disclosure norms.

**Capabilities (phased, each behind the gates above)**
1. **Passive recon** — attack-surface mapping from what the user already authorizes (their repos, their declared endpoints). No traffic to third parties.
2. **Authenticated DAST** — dynamic scanning of the user's *own* running app: auth/session testing, injection and misconfig probes, dependency-to-runtime correlation.
3. **Controlled exploit validation** — confirm a finding is real with a minimal, non-destructive proof-of-concept in an isolated environment, to kill false positives — never to cause harm or persist access.

The agent orchestrates these as tools, but the guardrail layer, not the model, holds
the authority to permit an action.

---

## Phase v5 — Platform & Enterprise

- ~~**Multi-language**~~ — done in Phase v1.x (seven languages for static analysis, eight dependency ecosystems).
- **Enterprise** — SSO/SAML, fine-grained RBAC, audit exports, self-host/on-prem, SOC 2.
- **Billing & plans**; usage metering (already recorded per scan) drives quotas.
- **Agent skill marketplace** — pluggable tools/rules; bring-your-own-model.
- ~~**Frontend**~~ — shipped in Phase v1.5.

---

## Success metrics

- **Precision / false-positive rate** on the benchmark set (the north star).
- **Time-to-remediation** — from finding surfaced to fix merged.
- **Coverage** — % of a repo's real, exploitable issues caught (recall).
- **Trust** — how often developers act on a finding vs. suppress it.

---

*This roadmap is directional, not a commitment of dates. Phases overlap; signal-quality
work (v1.x) continues throughout. Interface-level changes are reflected in
[`PROJECT_BOARD.md`](PROJECT_BOARD.md).*
