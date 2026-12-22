# Security

Vemirix is a security product, so the codebase holds itself to the same bar it
reports on. This document is a self-review of the v1 security posture: what is
protected, how, and what is explicitly deferred.

## Reporting a vulnerability

Please report suspected vulnerabilities privately to the maintainer rather than
opening a public issue. Include steps to reproduce and the affected component.
You will get an acknowledgement, and a fix or mitigation timeline.

## Data handling

**Secrets are never stored or transmitted in the clear.**
- The secrets scanner masks every matched value at detection time
  (`app/scanners/python/secrets.py`) — only a 4-character prefix plus
  `****REDACTED****` is kept.
- Normalization masks secret evidence again before it is written to the
  database (`app/scanners/normalize.py`, `_mask_evidence`), so `category=secrets`
  findings can never persist a raw value.
- Before any text is sent to an LLM it is passed through
  `sanitize_for_prompt` (`app/ai/tasks/common.py`), which redacts GitHub, AWS,
  OpenAI/Anthropic, Google, Slack and private-key patterns and generic
  `password=/secret=` assignments.
- AI usage metering (`app/models/ai_usage.py`) records only metadata (provider,
  model, token counts) — never prompts or code.

## Authentication & authorization

- Passwords are hashed with bcrypt via passlib (`app/core/security.py`); plain
  passwords are never stored or logged.
- Sessions use JWT (HS256) with short-lived access tokens (30 min) and separate
  refresh tokens (30 days). Token `type` is checked on decode so a refresh token
  cannot be used as an access token.
- Every workspace-scoped route verifies membership, and mutating actions
  (invite, role change) require `owner`/`admin`. The workspace owner's role
  cannot be changed via the API.

## Scan sandboxing

- Repositories are cloned shallowly (`git clone --depth=1`) into a unique temp
  directory under `CLONE_BASE_DIR`, and the directory is removed in a `finally`
  block whether the scan succeeds or fails (`app/workers/tasks.py`).
- Scanning is static analysis (secrets, git history, dependencies, SAST,
  architecture). Nothing from the checkout is executed: no install, build or test.
- The GitHub token is never put in a clone URL or the clone's `.git/config`: it
  reaches git as an HTTP header through `GIT_CONFIG_*` variables scoped to
  github.com, and any error text is redacted before it is stored.
- Every tool that reads repository content (git, Bandit, the ArchLens Node
  parser) runs with `tool_env()` (`app/scanners/base.py`): PATH, locale and proxy
  settings only. The worker's database URL, encryption keys and AI provider keys
  are not in their environment, so a parser bug triggered by a hostile
  repository cannot read them from there.
- **Not isolated per scan.** Scans from different workspaces run in the same
  worker container, in separate temp directories. A container or microVM per
  scan is the next step; self-hosting avoids the shared worker entirely.

## Report storage

- Local backend writes PDFs under `CLONE_BASE_DIR/reports` for development.
- The S3/R2 backend serves reports via short-lived presigned URLs
  (`S3_PRESIGNED_URL_EXPIRY`, default 1h) rather than public objects.
- The download endpoint requires authentication and workspace access.

## Transport & configuration

- `APP_SECRET_KEY` must be a long random value in production (`make secret`
  generates one). The default placeholder is only for local development.
- CORS origins are configured explicitly via `CORS_ORIGINS`.
- API docs (`/docs`, `/redoc`) and the schema (`/openapi.json`) are not served
  when `APP_ENV=production`.

## Outbound requests to customer-supplied hosts

`app/services/web/safe_http.py` is the only place the product fetches a URL a
customer typed, which makes it the only server-side request forgery surface.
It denies by default:

- http and https only; ports 80 and 443 only; no credentials in the URL.
- Every resolved address must be publicly routable. Loopback, private,
  link-local (where cloud metadata lives), CGNAT, multicast and reserved ranges
  are refused for IPv4 and IPv6, including the IPv4-mapped-IPv6 form.
- A host resolving to both public and private addresses is refused outright.
- Redirects are followed manually and re-validated at every hop, because a
  public URL that 302s to `169.254.169.254` is the standard way past a check
  that only looks at what the user typed.
- The connection is pinned to the validated address, with Host and TLS SNI set
  to the original name, so DNS rebinding cannot swap the target between the
  check and the connection.
- Bounded: 8s timeout, 4 redirects, 512KB read.
- Requests identify themselves as `Vemirix-Scanner` with a contact URL. A
  scanner disguised as a browser is indistinguishable from an attacker.

**Residual risk, stated:** pinning closes the rebinding window for the
connection we make, but a host can still serve us different content than it
serves anyone else. A scan reports what we saw, which is inherent to scanning
from outside.

## Known limitations (tracked for post-v1)

- ~~**GitHub OAuth tokens are stored plaintext at rest.**~~ Fixed 21.09.2026.
  Encrypted with Fernet via a `MultiFernet` keyring from `ENCRYPTION_KEYS`
  (first key encrypts, all are tried on read, which is what makes rotation
  possible). The encryption is a SQLAlchemy column type rather than a helper
  function, so a call site cannot forget to apply it. Migration `0003` converts
  rows written before the change, and refuses to report success if it finds
  plaintext it cannot convert.

  **What this does and does not protect against.** It protects a database dump,
  backup or replica — the realistic exposure. It does not protect against an
  attacker who already has the running process, because the key is in that
  process's environment alongside the database credentials. Real envelope
  encryption with a KMS would narrow that, and the deployment has no KMS;
  moving to one means changing `_keyring()` in `app/core/crypto.py` and nothing
  else.
- **Sign-out is enforced server-side** (28.10.2026). Tokens carry a session
  id; `/auth/logout` revokes that session and `/auth/logout-all` revokes every
  session of the account (`app/services/session_service.py`). Each OAuth
  `state` is accepted once.
- **Dependency scanning depends on the OSV API.** If OSV is unreachable for some
  packages the scan does not block; it adds an info finding naming the packages
  that were not checked, so a short report is not read as a clean one.
- Rate limiting is limited to failed password sign-ins (per email, per API
  process) and the one-active-scan-per-repo guard.
