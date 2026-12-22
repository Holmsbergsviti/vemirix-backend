"""
ARQ worker entry point.

Purpose:
- Defines WorkerSettings for the ARQ worker process.
- Run with: arq app.workers.runner.WorkerSettings
"""
from __future__ import annotations

from arq import cron
from arq.connections import RedisSettings

from app.db.session import AsyncSessionLocal
from app.services import activity_service, mcp_oauth_service
from app.services.fix_service import fail_stale_fixes
from app.services.pr_check_service import close_finished_checks
from app.services.repo_service import run_due_scans
from app.services.scan_service import SCAN_JOB_TIMEOUT_SECONDS, fail_stale_jobs
from app.services.session_service import purge_expired
from app.workers.fix import run_fix
from app.workers.queue import get_redis_settings
from app.workers.tasks import run_scan


async def reap_stale_scans(ctx: dict) -> int:
    """Fail scans whose worker died, so they stop blocking their repository,
    and post the outcome of any pull request check that was left open.

    Also drops sign-out records and MCP OAuth codes and tokens that have
    expired anyway, and activity log rows past their retention.
    """
    async with AsyncSessionLocal() as db:
        count = await fail_stale_jobs(db)
        await fail_stale_fixes(db)
        await purge_expired(db)
        await mcp_oauth_service.purge_expired(db)
        await activity_service.purge_old(db)
        await db.commit()
        # Pull request check runs whose scan ended without reporting back.
        await close_finished_checks(db)
    return count


async def start_scheduled_scans(ctx: dict) -> int:
    """Start the automatic rescans that are due (see repo_service.run_due_scans)."""
    async with AsyncSessionLocal() as db:
        return await run_due_scans(db)


class WorkerSettings:
    functions = [run_scan, run_fix]
    cron_jobs = [
        cron(reap_stale_scans, minute=set(range(0, 60, 10)), run_at_startup=True),
        cron(start_scheduled_scans, minute={5, 20, 35, 50}),
    ]
    redis_settings: RedisSettings = get_redis_settings()
    max_jobs = 5
    # Was 600: shorter than one SAST stage on the enterprise plan (1,800 s),
    # before cloning or AI triage, so big scans were always killed.
    job_timeout = SCAN_JOB_TIMEOUT_SECONDS
    keep_result = 3600       # keep results for 1 hour
    retry_jobs = True
    max_tries = 2
