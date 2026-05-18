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
    """Parse REDIS_URL into ARQ RedisSettings."""
    url = settings.redis_url
    # redis://[user:pass@]host[:port]/db
    url = url.replace("redis://", "")
    host_part, _, db_str = url.partition("/")
    host, _, port_str = host_part.partition(":")
    port = int(port_str) if port_str else 6379
    db = int(db_str) if db_str else 0
    return RedisSettings(host=host or "localhost", port=port, database=db)


async def enqueue_scan(job_id: str) -> None:
    """Enqueue a scan job for the worker to pick up."""
    from arq import create_pool
    from app.workers.tasks import run_scan

    redis = await create_pool(get_redis_settings())
    await redis.enqueue_job("run_scan", job_id)
    await redis.aclose()
