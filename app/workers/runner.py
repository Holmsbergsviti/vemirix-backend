"""
ARQ worker entry point.

Purpose:
- Defines WorkerSettings for the ARQ worker process.
- Run with: arq app.workers.runner.WorkerSettings
"""
from __future__ import annotations

from arq import Worker
from arq.connections import RedisSettings

from app.workers.queue import get_redis_settings
from app.workers.tasks import run_scan


class WorkerSettings:
    functions = [run_scan]
    redis_settings: RedisSettings = get_redis_settings()
    max_jobs = 5
    job_timeout = 600        # 10 minutes max per scan
    keep_result = 3600       # keep results for 1 hour
    retry_jobs = True
    max_tries = 2
