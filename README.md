# Vemirix

**AI-driven security scanning that tells you what to fix first.**

Vemirix connects to your GitHub repositories and finds the problems attackers
look for: leaked secrets, credentials hiding in git history, vulnerable
dependencies, exploitable code, logic bugs and a misconfigured live site. It
draws a map of how your app fits together and pins every finding to the part of
the code it lives in. Then an AI agent checks which findings are really
exploitable and writes the fix plan. Your team gets one risk score and a short
list, not four hundred alerts.

![Vemirix dashboard: risk per repository, what needs you, and recent scans](docs/assets/dashboard-overview.png)

<p align="center">
  <a href="docs/assets/vemirix-sample-report.pdf"><b>📄 Sample PDF report</b></a>
  &nbsp;·&nbsp;
  <a href="https://github.com/Holmsbergsviti/vemirix-frontend#try-it-in-a-minute"><b>▶ Full demo in one command</b></a>
  &nbsp;·&nbsp;
  <a href="docs/agents.md"><b>🤖 Use it from Claude, Cursor or CI</b></a>
</p>

---

## Why teams choose Vemirix

- **Precision over noise.** Findings are deduplicated, tests and vendored code
  are excluded, and test keys and placeholders are recognised, so what's left
  is worth reading.
- **One number to manage.** A deterministic 0–100 risk score per repository,
  and a *Risk over time* trend across the workspace that shows whether
  critical and high findings are actually going down.
- **An AI agent that does the first pass of triage.** It reads the code around
  each finding and rules it exploitable, needs review or not exploitable, with
  a reason. Then it explains each issue and writes an ordered fix plan.
- **A map of your app, with the bugs on it.** Every scan runs
  [ArchLens](https://github.com/Holmsbergsviti/archlens) to model routes,
  services, databases, queues and outside services, and the flow from each
  entry point. Each finding is pinned to its component.
- **Reports people can use.** A clean, branded PDF for your team, auditors or
  customers, or JSON through the API.
- **Works where your developers already are.** Claude, Claude Code, Cursor and
  any MCP client can run scans and read findings directly. CI can too.

## Measured, not promised

Every scanner change is gated by a labelled benchmark ([`evals/`](evals/README.md)):
23 cases with 128 known issues across secrets, git history and multi-language
static analysis, including cross-file taint, access-control and upload cases
and deliberate traps. The current baseline finds **all 128 with zero false
positives and zero duplicate reports**, and CI fails any change that makes it
worse. New rules are also run against real open-source projects (Juice Shop,
WebGoat, Ghost, Mastodon and others) to keep them quiet on good code.

## What it finds

| | |
|---|---|
| **Secrets** | API keys, tokens and passwords, by provider patterns and Shannon entropy. Values are masked before they are stored or sent to any AI model. |
| **Git history** | Credentials that were deleted from the code but still sit in an old commit, readable by every clone, fork and CI cache. |
| **Dependencies** | Known vulnerabilities from [OSV](https://osv.dev) for PyPI, npm, Go, RubyGems, Maven, Packagist, crates.io and NuGet, with the upgrade that fixes each one, grouped per package. |
| **Code (SAST)** | Python (Bandit plus Vemirix rules) and Vemirix's own taint-aware rules for JavaScript/TypeScript, Go, Java, Ruby, PHP and C#: SQL and command injection, SSRF, path traversal, XSS, open redirects, unsafe deserialization, disabled TLS checks, weak crypto. Request input is followed across files to the line that misuses it. |
| **Logic bugs** | From the architecture model: two requests spending the same balance, negative amounts that turn a charge into a refund, cents lost in rounding, database writes inside loops, and branches that can never run. They count toward the risk score. |
| **Deployed site** | After you verify domain ownership, a passive check of what the live site serves: security headers, cookies, TLS and exposed files, with single-page-app false alarms filtered out. |

![A scan's architecture map with findings pinned to components](docs/assets/scan-map.png)

Languages it can't analyse yet are named in the report rather than silently
skipped. Full policy: [`docs/scanning.md`](docs/scanning.md).

## Scan modes

| Mode | What runs | Good for |
|---|---|---|
| **Quick** | Secrets and dependencies | A check in seconds before a demo or release |
| **Standard** | Every scanner, including git history and the deployed site. No AI | Routine scans at no AI cost |
| **Deep** | Standard plus the AI triage agent, explanations, executive summary and fix plan | A full review |
| **Pull request** | Secrets, dependencies and SAST on a branch, reporting only what it introduces against its base | Gating code review |

Plans cap what a scan may use (repo size, history depth, AI budget), so costs
stay predictable.

**Automatic pull request checks.** Install the Vemirix GitHub App and turn on
PR checks for a repository: every pull request (forks included) gets a
pull-request scan and a **Vemirix** check with a pass/fail result, a summary,
and the new findings as annotations on their lines. You pick the severity that
fails it, or report only. Make it a required check to block risky merges.
Setup: [`DEPLOY.md`](DEPLOY.md#pull-request-checks-github-app).

## The AI triage agent, with guardrails

AI that guesses is worse than no AI. Vemirix's agent has to show its work:

- It can only rule a finding *not exploitable* after it has seen the code, and
  with a written reason. When unsure, the finding stays.
- Any new issue it reports must quote a real line of your code, or it is
  rejected.
- Dismissed findings are never deleted. They leave the score and the PDF but
  stay visible, so a person can overrule the agent.
- Spend is capped per scan. If the budget runs out or the provider fails,
  findings stay exactly as the scanners reported them.

Works with OpenAI or Anthropic models. Without an AI key, every other part of
Vemirix still works.

### Fix with AI

Pick a code finding and the agent writes the smallest fix and opens a pull
request. A person always merges it.

- The scanners run again on the changed code first. If the finding is still
  there, or something new appears, no pull request is opened.
- It only edits existing code: never CI files, lockfiles or the ignore file, and
  it may not silence a scanner. When there is no small, safe fix it says so.
- Only people with write access to the repository on GitHub can ask. The model
  never holds a GitHub token, and repository code is never run.
- Leaked credentials and dependency upgrades are not fixed this way.

Setup: [`DEPLOY.md`](DEPLOY.md#ai-fix-pull-requests).

## For AI agents and CI

Add Vemirix to **claude.ai or Claude Desktop** as a custom connector with the
URL `https://<api-host>/mcp`. You sign in, pick a workspace and what the
connection may do (read, scan, triage). No key to copy.

Claude Code, Cursor and other MCP clients use a scoped, revocable workspace
API key:

```bash
claude mcp add --transport http vemirix https://<api-host>/mcp --header "Authorization: Bearer vmx_..."
```

CI jobs and scripts use the same key with the REST API under
`/api/v1/agent`. Keys, scopes, tools and a CI example:
[`docs/agents.md`](docs/agents.md).

## Built for teams

Personal and organisation workspaces with owner, admin and member roles,
invite links, GitHub sign-in, scans of any branch, daily or weekly automatic
rescans, scan history, a "what changed since the last scan" comparison, dismissal of
findings as false positive or accepted risk (carried to future scans), a
`.vemirixignore` file, and AI usage metering. Repositories can be pinned,
grouped and put in the team's own order, and the list returns each
repository's latest score in a single request.

![Findings: grouped list beside the open finding](docs/assets/scan-findings.png)

## Security

Vemirix only reads repositories the user is authorised to access, performs
**defensive, read-only** analysis, and clones each repository into a temporary
directory deleted when the scan ends. Secrets are masked before they are stored
or sent to any model. Requests to user-supplied hosts go through an SSRF guard,
and the deployed-site check runs only on verified domains. See
[`SECURITY.md`](SECURITY.md) for the full posture and how to report a
vulnerability.

---

## For developers

This repo is the FastAPI API, the ARQ worker, the scanners, the AI layer and
the PDF reports. The web app lives in
[`vemirix-frontend`](https://github.com/Holmsbergsviti/vemirix-frontend); the HTTP
API is the seam, and [`docs/api.md`](docs/api.md) is the contract.

| Read | For |
|---|---|
| [`docs/development.md`](docs/development.md) | Architecture, local setup, deployment, API walkthrough, configuration, commands, tests |
| [`docs/architecture.md`](docs/architecture.md) | Component breakdown |
| [`docs/scanning.md`](docs/scanning.md) | What each scanner reports and why |
| [`docs/agents.md`](docs/agents.md) | API keys, MCP server, agent REST API |
| [`DEPLOY.md`](DEPLOY.md) | Step-by-step Railway deployment |
| [`ROADMAP.md`](ROADMAP.md) | What's next |
| [`AGENTS.md`](AGENTS.md) | Rules for AI coding agents working in this repo |

Quick start (Python 3.11+, Docker):

```bash
make install-dev && cp .env.example .env && make secret   # paste the key into .env
docker compose -f docker_compose.yml up postgres redis -d
make migrate && make run        # API on http://localhost:8000
make worker                     # in a second terminal
```

**Tech stack:** Python 3.11+ · FastAPI · SQLAlchemy 2 (async) + Alembic ·
PostgreSQL · Redis + ARQ · Pydantic v2 · WeasyPrint + Jinja2 · Bandit · OSV ·
OpenAI / Anthropic · Docker.

## Maintainer

Built and maintained by Vlad.

## License

Private repository — all rights reserved.
