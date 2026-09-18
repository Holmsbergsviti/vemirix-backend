"""
Central configuration loader.

Purpose:
- Loads environment variables and app settings (DB URL, Redis URL, secrets, env mode).
- Exposes a typed settings object used across the codebase.
"""
import tempfile
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # ── Application ────────────────────────────────────────────────────────
    app_env: Literal["development", "staging", "production"] = "development"
    app_secret_key: str = "change-me-to-a-long-random-string-at-least-32-chars"
    app_base_url: str = "http://localhost:8000"
    frontend_url: str = "http://localhost:3000"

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

    # ── AI Providers ───────────────────────────────────────────────────────
    ai_default_provider: Literal["openai", "anthropic"] = "openai"
    ai_default_model_profile: Literal["fast", "balanced", "best"] = "balanced"

    openai_api_key: str = ""
    openai_model_fast: str = "gpt-4o-mini"
    openai_model_balanced: str = "gpt-4o"
    openai_model_best: str = "gpt-4o"

    anthropic_api_key: str = ""
    anthropic_model_fast: str = "claude-haiku-3-5-20241022"
    anthropic_model_balanced: str = "claude-3-5-sonnet-20241022"
    anthropic_model_best: str = "claude-3-5-sonnet-20241022"

    # ── Workers / Clone sandbox ────────────────────────────────────────────
    clone_base_dir: str = str(Path(tempfile.gettempdir()) / "vemirix-clones")
    max_concurrent_scans_per_workspace: int = 3

    # ── JWT ────────────────────────────────────────────────────────────────
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 30
    refresh_token_expire_days: int = 30

    # ── CORS origins ───────────────────────────────────────────────────────
    cors_origins: list[str] = ["http://localhost:3000", "http://localhost:5173"]

    @field_validator("cors_origins", mode="before")
    @classmethod
    def parse_cors_origins(cls, v: str | list[str]) -> list[str]:
        if isinstance(v, str):
            return [origin.strip() for origin in v.split(",")]
        return v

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
