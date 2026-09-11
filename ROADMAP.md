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

## Phase v1.x — Hardening & Signal (near-term)

Small, high-leverage improvements on the existing base.

- [x] **Cut SAST noise** — exclude tests/vendored code from Bandit.
- [ ] **Activate the AI layer in prod** — provider keys + prompt tuning; cache explanations by fingerprint.
- [ ] **Report delivery** — finish S3/R2 wiring; signed, expiring download links.
- [ ] **Security hardening** (from `SECURITY.md`): encrypt GitHub tokens at rest (KMS/envelope), JWT revocation list on logout, per-endpoint rate limiting.
- [ ] **Finding lifecycle** — suppressions, "won't fix", and a per-repo baseline so rescans only surface *new* issues.
- [ ] **More scanners** — IaC/Dockerfile checks, `.env`/config misconfig, license flags.
- [ ] **Quality harness** — benchmark repos with labeled findings; track precision/recall and false-positive rate release over release.

---

## Phase v2 — Continuous & Integrated

Move from "scan on demand" to "always watching."

- **GitHub App** (beyond OAuth): Checks API status on commits, inline PR annotations, and a pass/fail gate.
- **Diff-aware scanning** — on a PR, scan only what changed; report deltas, not the whole backlog.
- **Scheduled rescans** + **webhooks** (scan on push / on release).
- **Notifications** — Slack, email, and a digest of new criticals.
- **Trends** — risk-score history per repo, mean-time-to-remediation, exposure over time.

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
3. **Remediation agent** — draft the fix, open a **pull request**, and attach a verification checklist. Human approves the merge — always.
4. **Q&A agent** — "Is this repo vulnerable to X?", "What changed in our risk since last month?" answered over the repo + findings.
5. **Scan-planning agent** — choose which scanners/depth to run based on the repo's stack and history, instead of running everything every time.

**Foundations this needs:** a typed tool interface, a plan-execute loop with step limits and cost budgets, an **evaluation harness** (agent decisions scored against labeled data), and prompt/version pinning so behavior is reproducible.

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

- **Multi-language** — expand scanners beyond Python (JS/TS, Go, Java, …).
- **Enterprise** — SSO/SAML, fine-grained RBAC, audit exports, self-host/on-prem, SOC 2.
- **Billing & plans**; usage metering (already recorded per scan) drives quotas.
- **Agent skill marketplace** — pluggable tools/rules; bring-your-own-model.
- **Frontend** — the web UI (the current product is API-only); dashboards, finding triage, and report viewing.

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
