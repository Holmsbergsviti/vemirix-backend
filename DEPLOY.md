# Deploying Vemirix on Railway

This walks you through a full Railway deployment: **API + background worker +
PostgreSQL + Redis**, all in one project. Budget ~10–15 minutes.

> Cost note: this runs four services 24/7 (~$5–12/mo on the Hobby plan). Set a
> workspace **usage limit** first (soft $10 / hard $20), and **pause or delete
> the project when you're not testing** to stay near the $5 floor.

---

## 0. Prerequisites

- The repo pushed to GitHub (see the git commands you ran for the `complete-v1` branch).
- A Railway account on the **Hobby** plan.
- A **GitHub OAuth app** (create at https://github.com/settings/developers → *New OAuth App*).
  You'll set its callback URL in step 5, once you know the API's public URL.
- Optional: an **OpenAI or Anthropic API key** (scans work without one — you just
  get scanner findings + risk score and no AI-written summaries).
- Optional but recommended for working PDF downloads: a **Cloudflare R2** bucket
  (free tier, 10 GB) — see step 6.

---

## 1. Create the project from GitHub

1. Railway dashboard → **New Project** → **Deploy from GitHub repo**.
2. Pick your `vemirix-backend` repo (authorize Railway for the repo if asked).
3. Railway creates one service and starts a build from the `Dockerfile`. Rename
   this service to **`vemirix-api`** (service → Settings → Name).

Leave it building; it may fail its first boot until Postgres/Redis and env vars
exist. That's expected — you'll fix it in the next steps.

## 2. Add Postgres and Redis

In the same project canvas:

1. **New** → **Database** → **Add PostgreSQL**.
2. **New** → **Database** → **Add Redis**.

Railway provisions both and exposes connection strings as service variables
(`DATABASE_URL` on Postgres, `REDIS_URL` on Redis). You'll reference these from
the app services rather than copy-pasting them.

## 3. Add the worker service

1. **New** → **GitHub Repo** → select the **same** `vemirix-backend` repo again.
2. Rename this service to **`vemirix-worker`**.

Now you have two app services (`vemirix-api`, `vemirix-worker`) building from the
same repo and Dockerfile. They differ only by env vars (next step). The worker
needs **no public domain**.

## 4. Set environment variables

Open each service → **Variables** tab. Use Railway **reference variables** for
the database URLs so they wire automatically (replace `Postgres`/`Redis` with the
actual service names if you renamed them).

**`vemirix-api` — Variables:**

| Key | Value |
|---|---|
| `WORKER_MODE` | `false` |
| `APP_ENV` | `production` |
| `APP_SECRET_KEY` | *(a long random string — run `make secret` locally. With `APP_ENV=production` the app refuses to start if this is unset, the default, or under 32 characters)* |
| `ENCRYPTION_KEYS` | *(a Fernet key — see the warning below)* |

> ### `STORAGE_BACKEND=local` does not work across two services
>
> The API and the worker are separate services with separate filesystems. A PDF
> the worker writes to its own disk is not a file the API can serve, so local
> storage only ever worked on a laptop running both.
>
> This no longer breaks downloads: the API renders reports on demand from the
> database, so **no storage backend is required at all**. Set
> `STORAGE_BACKEND=s3` (with the `S3_*` variables) only when you want stored
> copies and presigned links — at which point the worker uploads them and the
> API redirects instead of rendering.
| `DATABASE_URL` | `${{Postgres.DATABASE_URL}}` |
| `REDIS_URL` | `${{Redis.REDIS_URL}}` |
| `APP_BASE_URL` | *(the API's public URL — fill in after step 5)* |
| `FRONTEND_URL` | *(your frontend URL, or the same API URL for now)* |
| `GITHUB_CLIENT_ID` | *(from your GitHub OAuth app)* |
| `GITHUB_CLIENT_SECRET` | *(from your GitHub OAuth app)* |
| `GITHUB_APP_ID`, `GITHUB_APP_SLUG`, `GITHUB_APP_PRIVATE_KEY`, `GITHUB_APP_WEBHOOK_SECRET` | *(optional)* Automatic pull request checks. Set on **both** services; see "Pull request checks" below |
| `OPENAI_API_KEY` | *(optional)* |
| `ANTHROPIC_API_KEY` | *(optional)* |
| `AI_DEFAULT_PROVIDER` | `openai`, `anthropic`, or `ollama` (free local model, see below) |
| `STORAGE_BACKEND` | `local` for a first smoke test, or `s3` (step 6) |
| `LIVE_SCANS_ENABLED` | `false` (default). Set `true` to allow Live (active DAST) scans — see note below |
| `LIVE_SCANS_SKIP_VERIFICATION` | `false` (default). A testing escape hatch — leave it off unless you know you need it; see note below |

> ### `LIVE_SCANS_ENABLED` is the kill switch for Live mode
>
> Live mode actively probes a running site, so it is off by default. Setting
> `LIVE_SCANS_ENABLED=true` turns it on; setting it back to `false` halts every
> live scan at once, whatever a workspace has configured. Even when it is on, a
> live scan still only runs against a domain the workspace has **verified**, and
> all traffic still goes through the SSRF-safe fetcher.
>
> **Set it on both services.** The API reads it to offer the mode (and refuse it
> with `422` while off); the **worker** reads it to actually run the probe. If
> only one has it, the mode either can't be started or starts and does nothing.

> ### `LIVE_SCANS_SKIP_VERIFICATION` — a testing escape hatch, off by default
>
> Normally Vemirix scans a deployment (passive **or** live) only after the
> workspace proves it owns the domain. Setting `LIVE_SCANS_SKIP_VERIFICATION=true`
> skips that ownership check, so a deployment URL is scanned without verifying it
> first. It exists for a single-tenant operator probing their **own** sites while
> testing; on a multi-tenant deployment it would let one workspace point Vemirix
> at a domain it does not own, so leave it `false` there.
>
> It does **not** loosen the SSRF guard: `safe_http` still refuses any non-public
> host and any port but 80/443. Set it on the **worker** (which runs the scans).
> Turn it back off once you are done testing.

**`vemirix-worker` — Variables:** the same as above **except** set
`WORKER_MODE=true`, and it does **not** need `APP_BASE_URL` / `FRONTEND_URL`.
If you turn on `LIVE_SCANS_ENABLED` (or `LIVE_SCANS_SKIP_VERIFICATION`), set it
here too (see the notes above).
> ### Set `ENCRYPTION_KEYS` before you deploy, not after
>
> Generate it with:
>
> ```bash
> python3 -c "import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())"
> ```
>
> Set it on **both** the API and the worker — they share a database, so a token
> written by one is read by the other.
>
> Startup runs `alembic upgrade head`, and migration `0003` encrypts any GitHub
> tokens still stored in plaintext. If there are rows to convert and no key is
> set, **the migration fails and the deploy fails with it.** That is deliberate:
> the alternative is a migration that reports success while leaving live
> credentials in the clear. Set the variable first and the deploy is uneventful.
>
> Losing this key means every stored GitHub token becomes unreadable and every
> user has to reconnect GitHub. Keep it wherever you keep `APP_SECRET_KEY`.

It **does** need `DATABASE_URL`, `REDIS_URL`, `APP_SECRET_KEY`, `ENCRYPTION_KEYS`, the GitHub creds,
any AI keys, and the same `STORAGE_BACKEND` settings.

> The app auto-normalizes the Postgres URL (`postgresql://` → `postgresql+asyncpg://`)
> and the Redis URL parser now handles Railway's authenticated `redis://default:…@…`
> form, so you can paste the reference variables as-is.

## 5. Give the API a public URL + health check

1. `vemirix-api` → **Settings** → **Networking** → **Generate Domain**. Copy the
   URL (e.g. `https://vemirix-api-production.up.railway.app`).
2. Put that URL in the API's `APP_BASE_URL` variable.
3. `vemirix-api` → **Settings** → **Deploy** → **Health Check Path** = `/health`.
   (Leave the worker's health check blank — it has no HTTP server.)
4. In your **GitHub OAuth app**, set:
   - **Homepage URL** = your **frontend** URL (e.g. `https://vemirix.netlify.app`)
   - **Authorization callback URL** = `<FRONTEND URL>/auth/github/callback`

   > The callback points at the **frontend**, not the API. GitHub redirects a
   > browser, and the API's callback answers with JSON — sending the browser
   > there would leave the user looking at a page of JSON containing their own
   > tokens, with no way for the app to collect them. The frontend receives the
   > `code`, posts it to the API, and stores what comes back.
   >
   > The API builds this same URL from `FRONTEND_URL`, and sends it on both the
   > authorize request and the token exchange — GitHub requires the two to
   > match. So **`FRONTEND_URL` must be set correctly on the API service**, or
   > sign-in fails with a redirect_uri mismatch.

5. Set `CORS_ORIGINS` on the API to include the frontend origin, e.g.
   `https://vemirix.netlify.app`. Without it every browser request fails with a
   CORS error while working perfectly from curl.

## 6. (Recommended) Report storage via Cloudflare R2

The API and worker are separate services with ephemeral disks, so `local` PDF
storage means a report generated by the worker can't be downloaded from the API.
For working downloads, use S3-compatible storage. Cloudflare R2 has a free tier:

1. Create an R2 bucket (e.g. `vemirix-reports`) and an API token (Access Key ID +
   Secret).
2. On **both** `vemirix-api` and `vemirix-worker`, set:

| Key | Value |
|---|---|
| `STORAGE_BACKEND` | `s3` |
| `S3_BUCKET_NAME` | `vemirix-reports` |
| `S3_ENDPOINT_URL` | `https://<accountid>.r2.cloudflarestorage.com` |
| `S3_ACCESS_KEY_ID` | *(R2 access key)* |
| `S3_SECRET_ACCESS_KEY` | *(R2 secret)* |
| `S3_REGION` | `auto` |

(Skip this for a first smoke test; scans still run, only the PDF download needs it.)

## 7. Deploy & migrate

Trigger a redeploy of both services (they redeploy automatically when you save
variables). On the **API's** first successful boot, `docker-entrypoint.sh` runs
`alembic upgrade head` automatically, creating all tables. No manual migration
step is needed.

Watch each service's **Deploy Logs**:
- `vemirix-api`: should show migrations running, then `Uvicorn running…`, then
  the health check going green.
- `vemirix-worker`: should show `Starting ARQ worker…` and then wait for jobs.

## 8. Verify it works

Replace `<API>` with your API URL:

```bash
# 1. Health
curl https://<API>/health
# → {"status":"ok","version":"0.1.0","app":"Vemirix"}

# 2. Register a user
curl -X POST https://<API>/api/v1/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email":"you@example.com","password":"SecurePass1!","display_name":"You"}'
# → returns a user + tokens

# 3. Interactive API docs
open https://<API>/docs   # disabled automatically in production? No — /docs is on unless APP_ENV=production
```

> Note: `/docs` and `/redoc` are disabled when `APP_ENV=production`. If you want
> to click around the Swagger UI on your test deployment, set `APP_ENV=development`
> on the API service (keep it `production` for a real launch).

To exercise the full scan pipeline you'll connect GitHub (via the OAuth flow),
attach a repo, and start a scan; the worker picks it up from Redis, runs the
scanners + AI, stores findings, and generates the PDF.

---

## Pull request checks (GitHub App)

Vemirix can scan every pull request by itself and post a **Vemirix** check on
it: pass or fail, a summary, and the new findings as comments on their lines.
It uses the GitHub App you already sign in with.

1. GitHub → Settings → Developer settings → GitHub Apps → your Vemirix app.
2. **General**: note the **App ID** and the URL name (`github.com/apps/<slug>`).
   Under *Private keys* click **Generate a private key**; a `.pem` downloads.
3. **Webhook**: tick *Active*, URL `https://<your API>/api/v1/github/webhook`,
   and a long random **Webhook secret** (`openssl rand -hex 32`).
4. **Permissions** → Repository: **Checks: Read and write**, **Pull requests:
   Read-only**, **Contents: Read-only** (Metadata stays read-only).
   **Subscribe to events**: *Pull request*, *Check run*, *Check suite*.
   Existing installations must accept the new permissions (GitHub emails the
   owner; or Settings → Applications → Configure → *Review request*).
5. Set on **both** the API and the worker:

   | Variable | Value |
   |---|---|
   | `GITHUB_APP_ID` | the App ID |
   | `GITHUB_APP_SLUG` | the URL name |
   | `GITHUB_APP_PRIVATE_KEY` | the whole `.pem` file. If the host cannot hold newlines, paste it with `\n` in place of each line break |
   | `GITHUB_APP_WEBHOOK_SECRET` | the secret from step 3 |

6. In Vemirix, open a repository → **Pull request checks** and pick when the
   check should fail. You need write access to the repository on GitHub, and
   the App installed on it (the card links to the install page).
7. To make it block merges: GitHub repo → Settings → Branches → branch
   protection → *Require status checks* → **Vemirix**.

The API's webhook endpoint answers `404` until all four variables are set. The
worker uses the App to clone the PR (forks too) and to post the result; a scan
that cannot finish posts a *neutral* result, never a failure.

## AI fix pull requests

**Fix with AI** on a finding has the AI write the change and opens a pull
request with it. It needs everything in "Pull request checks" above, plus:

1. GitHub App → **Permissions** → Repository: raise **Contents** and **Pull
   requests** to **Read and write**, then accept the new permissions on each
   installation (Settings → Applications → Configure → *Review request*).
2. An AI provider key on **both** the API and the worker (`ANTHROPIC_API_KEY` or
   `OPENAI_API_KEY`, with `AI_DEFAULT_PROVIDER`), and a plan with an AI budget.

Optional: `AI_FIX_MODEL_PROFILE` (`best`), `AI_FIX_MAX_TOKENS` per fix (200000),
`MAX_FIXES_PER_WORKSPACE` at once (3), and `AI_FIX_ENABLED=false` to turn it off.

## Cost control (do this now)

- Workspace → **Usage** → **Set Usage Limits**: soft `$10`, hard `$20`.
- When you're done testing for a while, **pause** the services (or delete the
  project) — you're billed while they run, even idle. Your Postgres/Redis data
  persists on the Hobby plan.

## Troubleshooting

- **API deploy stuck / unhealthy:** check that `DATABASE_URL` and `REDIS_URL`
  reference variables resolved (Variables tab shows the resolved value), and that
  Postgres/Redis finished provisioning.
- **Scans never leave "queued":** the worker isn't running or can't reach Redis —
  check `vemirix-worker` logs and that it has the same `REDIS_URL`.
- **Report download 404s:** you're on `STORAGE_BACKEND=local` with split services —
  switch to R2 (step 6).
- **GitHub login fails:** the OAuth callback URL must exactly match
  `<API URL>/api/v1/auth/github/callback`.


## Free AI with a local model (Ollama)

The AI features, including the triage agent, can run on a free open model
through [Ollama](https://ollama.com) instead of a paid API. Nothing is sent
to a third party. Quality is lower than a frontier model, and a CPU-only
machine is slow (minutes per scan), but it costs nothing per token.

Set on **both** the api and worker services:

| Variable | Value |
|---|---|
| `AI_DEFAULT_PROVIDER` | `ollama` |
| `OLLAMA_BASE_URL` | where the worker reaches Ollama, ending in `/v1` |
| `OLLAMA_MODEL` | `qwen2.5-coder:7b` (needs tool calling; `qwen3:8b` and `llama3.1:8b` also work) |
| `AI_TRIAGE_MODEL_PROFILE` | `fast` |

**Locally (docker compose):** `docker compose -f docker_compose.yml --profile local-ai up`
starts an `ollama` service and pulls the model; the default
`OLLAMA_BASE_URL=http://ollama:11434/v1` already points at it.

**On Railway:** add a service from the Docker image `ollama/ollama`, attach a
volume at `/root/.ollama`, set `OLLAMA_CONTEXT_LENGTH=32768` on it (the
default context is small and silently cuts long prompts), and set its start
command to
`/bin/sh -c "ollama serve & sleep 3 && ollama pull qwen2.5-coder:7b && wait"`.
Then set `OLLAMA_BASE_URL=http://<service-name>.railway.internal:11434/v1` on
the worker. The model is free; the service's RAM (about 8 GB) and CPU are
billed like any other Railway service.

**On your own computer:** install Ollama, run `ollama pull qwen2.5-coder:7b`,
start it with `OLLAMA_CONTEXT_LENGTH=32768 ollama serve`, and point `OLLAMA_BASE_URL` at it. A hosted worker cannot reach your
computer's `localhost`; it needs a tunnel (for example Cloudflare Tunnel) to
port 11434. Protect that URL: Ollama has no authentication of its own.
