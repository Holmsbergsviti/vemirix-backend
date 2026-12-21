"""
Job queue setup using ARQ (async Redis queue).

Purpose:
- Defines queue connection settings.
- Provides enqueue helpers used by services.
"""
from __future__ import annotations

from arq.connections import RedisSettings

from app.core.config import settings


def get_redis_settings() -> RedisSettings:
    """Parse REDIS_URL into ARQ RedisSettings.

    Uses ARQ's own DSN parser so authenticated URLs work — managed hosts
    (Railway, Render, Upstash, …) hand you a URL like
    ``redis://default:<password>@host:6379/0`` and, for TLS, ``rediss://…``.
    A naive split on ``:`` / ``/`` mis-parses the credentials, so delegate.
    """
    return RedisSettings.from_dsn(settings.redis_url)


async def enqueue_fix(attempt_id: str) -> None:
    """Enqueue an AI fix attempt for the worker to pick up."""
    from arq import create_pool

    redis = await create_pool(get_redis_settings())
    await redis.enqueue_job("run_fix", attempt_id, _job_id=f"fix-{attempt_id}")
    await redis.aclose()


async def enqueue_scan(job_id: str) -> None:
    """Enqueue a scan job for the worker to pick up."""
    from arq import create_pool


    redis = await create_pool(get_redis_settings())
    # The scan id as the ARQ job id: enqueueing the same scan twice is a no-op.
    await redis.enqueue_job("run_scan", job_id, _job_id=job_id)
    await redis.aclose()
