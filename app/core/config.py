"""
Central configuration loader.

Purpose:
- Loads environment variables and app settings (DB URL, Redis URL, secrets, env mode).
- Exposes a typed settings object used across the codebase.
"""
import json
import tempfile
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

_DEFAULT_SECRET_KEY = "change-me-to-a-long-random-string-at-least-32-chars"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # ── Application ────────────────────────────────────────────────────────
    app_env: Literal["development", "staging", "production"] = "development"
    app_secret_key: str = _DEFAULT_SECRET_KEY
    app_base_url: str = "http://localhost:8000"
    frontend_url: str = "http://localhost:3000"

    @model_validator(mode="after")
    def _refuse_weak_secret_in_production(self) -> "Settings":
        """
        APP_SECRET_KEY signs every session token. Left at the published
        default, anyone can mint a token for any user id and walk in. Starting
        is refused, with the fix in the message, because there is no safe way
        to run like that.
        """
        if self.app_env == "production" and (
            self.app_secret_key == _DEFAULT_SECRET_KEY or len(self.app_secret_key) < 32
        ):
            raise ValueError(
                "APP_SECRET_KEY is unset, the default, or shorter than 32 characters, "
                "and APP_ENV is production: anyone could forge sign-in tokens. "
                "Set it to a long random value (make secret)."
            )
        return self

    @property
    def is_production(self) -> bool:
        return self.app_env == "production"

    @property
    def debug(self) -> bool:
        return self.app_env == "development"

    # ── Database ───────────────────────────────────────────────────────────
    database_url: str = "postgresql+asyncpg://vemirix:vemirix@localhost:5432/vemirix"

    @field_validator("database_url", mode="before")
    @classmethod
    def fix_database_url(cls, v: str) -> str:
        # Render (and many providers) give postgres:// or postgresql:// — convert for asyncpg
        if v.startswith("postgres://"):
            return v.replace("postgres://", "postgresql+asyncpg://", 1)
        if v.startswith("postgresql://"):
            return v.replace("postgresql://", "postgresql+asyncpg://", 1)
        return v

    # ── Redis ──────────────────────────────────────────────────────────────
    redis_url: str = "redis://localhost:6379/0"

    # ── GitHub OAuth ───────────────────────────────────────────────────────
    github_client_id: str = ""
    github_client_secret: str = ""

    @property
    def github_redirect_uri(self) -> str:
        """
        Where GitHub sends the browser after the user authorizes.

        This points at the FRONTEND, not the API. GitHub redirects a browser,
        and the API's callback answers with JSON — so pointing it here would
        leave the user staring at a page of JSON containing their own tokens,
        with no way for the app to pick them up. Instead the frontend receives
        the code and posts it to /auth/github/callback itself.

        The same value is sent on both the authorize request and the token
        exchange; GitHub requires them to match, which is why this is one
        property rather than two strings.
        """
        return f"{self.frontend_url}/auth/github/callback"

    # ── GitHub App (automatic pull request checks) ─────────────────────────
    # The same GitHub App that signs users in, with checks:write,
    # pull_requests:read and contents:read added and the `pull_request` and
    # `check_run` webhook events on. All four are needed for PR checks; with
    # any missing the feature reports itself as not set up and nothing else
    # changes. See DEPLOY.md, "Pull request checks".
    github_app_id: str = ""
    # The App's URL name (github.com/apps/<slug>), for the install link.
    github_app_slug: str = ""
    # PEM private key. Hosts that cannot hold newlines may use literal "\n".
    github_app_private_key: str = ""
    github_app_webhook_secret: str = ""
    # PR checks queued or running at once per workspace. Anyone can open a pull
    # request on a public repository, so this bounds what strangers can queue.
    max_pr_checks_per_workspace: int = 5

    @property
    def github_app_enabled(self) -> bool:
        return bool(
            self.github_app_id and self.github_app_slug
            and self.github_app_private_key and self.github_app_webhook_secret
        )

    @property
    def github_app_install_url(self) -> str | None:
        if not self.github_app_slug:
            return None
        return f"https://github.com/apps/{self.github_app_slug}/installations/new"

    # ── AI Providers ───────────────────────────────────────────────────────
    ai_default_provider: Literal["openai", "anthropic", "ollama"] = "openai"
    ai_default_model_profile: Literal["fast", "balanced", "best"] = "balanced"

    openai_api_key: str = ""
    openai_model_fast: str = "gpt-4o-mini"
    openai_model_balanced: str = "gpt-4o"
    openai_model_best: str = "gpt-4o"

    # A local model served by Ollama (free; nothing leaves your machines), or
    # any other server speaking the OpenAI chat API: set the base URL and,
    # if it needs one, a key. One model serves every profile unless the
    # per-profile names are set. It must support tool calling for the triage
    # agent (qwen2.5-coder, qwen3, llama3.1 and later do).
    ollama_base_url: str = "http://localhost:11434/v1"
    ollama_api_key: str = ""
    ollama_model: str = "qwen2.5-coder:7b"
    ollama_model_fast: str = ""
    ollama_model_balanced: str = ""
    ollama_model_best: str = ""
    # Local models are slow on a CPU; one request may take minutes.
    ollama_timeout_seconds: float = 600.0

    anthropic_api_key: str = ""
    anthropic_model_fast: str = "claude-haiku-5-5"
    anthropic_model_balanced: str = "claude-sonnet-5-5"
    anthropic_model_best: str = "claude-opus-5-5"

    # AI triage agent (app/ai/agent/triage.py): reviews static-analysis
    # findings against the code and checks for SSRF, path traversal and
    # unverified JWTs. Runs when the default provider is usable: an API key
    # for openai/anthropic, or a reachable server for ollama.
    ai_triage_enabled: bool = True
    ai_triage_model_profile: Literal["fast", "balanced", "best"] = "balanced"
    ai_triage_max_tokens: int = 400_000

    # AI fix agent (app/ai/agent/fix.py): writes a fix for one finding when a
    # member asks, and opens a pull request through the GitHub App, which needs
    # contents:write and pull_requests:write for it. See DEPLOY.md.
    ai_fix_enabled: bool = True
    ai_fix_model_profile: Literal["fast", "balanced", "best"] = "best"
    ai_fix_max_tokens: int = 200_000
    # Fixes queued or running at once per workspace: each one is a model run.
    max_fixes_per_workspace: int = 3

    # ── Agent API (API keys) ───────────────────────────────────────────────
    # Requests per minute per API key on /api/v1/agent and /mcp, with bursts up
    # to the same number. Counted per API process. 0 turns the limit off.
    agent_rate_limit_per_minute: int = 120

    # ── Workers / Clone sandbox ────────────────────────────────────────────
    clone_base_dir: str = str(Path(tempfile.gettempdir()) / "vemirix-clones")
    max_concurrent_scans_per_workspace: int = 3

    # ── Architecture map (ArchLens) ────────────────────────────────────────
    # ArchLens runs on every scan. The Docker image installs Node and a pinned
    # ArchLens at /opt/archlens; without them scans still run, with no map.
    archlens_dir: str = "/opt/archlens"
    archlens_node: str = "node"
    archlens_timeout_seconds: int = 180
    archlens_max_memory_mb: int = 1024

    # ── Live (active DAST) scanning ────────────────────────────────────────
    # The kill switch for Live mode. Off by default: active probing of a
    # running site is opt-in per server. Setting it back to false halts every
    # live scan at once, whatever a workspace has configured.
    live_scans_enabled: bool = False
    # Testing escape hatch: skip the domain-ownership check before scanning a
    # deployment (passive or active). OFF by default and meant to stay off --
    # it exists for a single-tenant operator probing their own sites without the
    # verification dance. It does NOT loosen the SSRF guard: safe_http still
    # refuses any non-public host and any port but 80/443. Turn it back off once
    # you are done testing.
    live_scans_skip_verification: bool = False

    # ── JWT ────────────────────────────────────────────────────────────────
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 30
    refresh_token_expire_days: int = 30

    # ── CORS origins ───────────────────────────────────────────────────────
    # `NoDecode` is load-bearing. Without it pydantic-settings treats any
    # list[str] as a "complex" field and runs json.loads() on the raw
    # environment value BEFORE field validators run — so the validator below
    # never sees it, and CORS_ORIGINS=https://example.com raises SettingsError
    # at import. That crashes the process before uvicorn binds, which on a
    # platform health check looks like an unexplained deploy failure rather
    # than a config error. Deploy hosts hand you a plain string, so a plain
    # string has to be the form that works.
    cors_origins: Annotated[list[str], NoDecode] = [
        "http://localhost:3000",
        "http://localhost:5173",
    ]

    @field_validator("cors_origins", mode="before")
    @classmethod
    def parse_cors_origins(cls, v: str | list[str]) -> list[str]:
        """Accept a comma-separated string, a JSON array, or a real list."""
        if isinstance(v, list):
            return [str(origin).strip() for origin in v]
        raw = str(v).strip()
        if raw.startswith("["):
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                pass
            else:
                if isinstance(parsed, list):
                    return [str(origin).strip() for origin in parsed]
        return [origin.strip() for origin in raw.split(",") if origin.strip()]

    # ── Secrets at rest ────────────────────────────────────────────────────
    # Fernet keys for encrypting stored secrets (currently GitHub OAuth
    # tokens). The FIRST key encrypts; every key is tried when decrypting,
    # which is what makes rotation possible: prepend the new key, leave the old
    # one until every row has been re-encrypted, then drop it.
    #
    # Same NoDecode treatment as cors_origins, and for the same reason: a host
    # hands you a plain string, and pydantic-settings would otherwise try to
    # JSON-decode it before any validator runs and take the process down at
    # import.
    #
    # Unset means the app still starts and serves everything that does not
    # touch a stored secret; writing one then fails loudly rather than falling
    # back to plaintext. See app/core/crypto.py.
    encryption_keys: Annotated[list[str], NoDecode] = []

    @field_validator("encryption_keys", mode="before")
    @classmethod
    def parse_encryption_keys(cls, v: str | list[str] | None) -> list[str]:
        """Accept a comma-separated string, a JSON array, or a real list."""
        if v is None:
            return []
        if isinstance(v, list):
            return [str(k).strip() for k in v if str(k).strip()]
        raw = str(v).strip()
        if raw.startswith("["):
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                pass
            else:
                if isinstance(parsed, list):
                    return [str(k).strip() for k in parsed if str(k).strip()]
        return [k.strip() for k in raw.split(",") if k.strip()]

    # ── Plans ──────────────────────────────────────────────────────────────
    # Applied to every workspace until Workspace.plan exists (see
    # TIERING_AND_BUDGETS). Keeping it here means the limits can be tightened
    # on a running deployment without a migration.
    default_plan: Literal["free", "team", "enterprise"] = "team"

    # ── Object storage (PDF reports) ───────────────────────────────────────
    storage_backend: Literal["local", "s3"] = "local"

    # S3 / Cloudflare R2 (used when storage_backend = "s3")
    s3_bucket_name: str = "vemirix-reports"
    s3_region: str = "auto"
    s3_endpoint_url: str = ""           # leave empty for AWS; set for R2/MinIO
    s3_access_key_id: str = ""
    s3_secret_access_key: str = ""
    s3_presigned_url_expiry: int = 3600  # seconds


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
