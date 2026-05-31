"""
Scan service.

Purpose:
- Create scan jobs, get status, list findings, cancel scans.
- Enqueues the scan task to the ARQ worker queue.
"""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.errors import ForbiddenError, NotFoundError, RateLimitError
from app.core.logging import get_logger
from app.db.base import new_uuid
from app.models.repo import Repo
from app.models.scan_job import ScanJob, ScanStatus
from app.models.workspace import WorkspaceMember

logger = get_logger(__name__)


async def _assert_repo_access(db: AsyncSession, repo_id: str, user_id: str) -> Repo:
    repo = await db.scalar(select(Repo).where(Repo.id == repo_id, Repo.is_active == True))
    if not repo:
        raise NotFoundError("Repository not found.")
    member = await db.scalar(
        select(WorkspaceMember).where(
            WorkspaceMember.workspace_id == repo.workspace_id,
            WorkspaceMember.user_id == user_id,
        )
    )
    if not member:
        raise ForbiddenError("You do not have access to this repository.")
    return repo


async def create_scan_job(
    db: AsyncSession,
    repo_id: str,
    user_id: str,
    mode: str = "safe",
) -> ScanJob:
    repo = await _assert_repo_access(db, repo_id, user_id)

    # Rate limit: max 3 active scans per workspace
    active = await db.scalar(
        select(ScanJob).where(
            ScanJob.repo_id == repo_id,
            ScanJob.status.in_(["queued", "running"]),
        )
    )
    if active:
        raise RateLimitError("A scan is already running for this repository.")

    job = ScanJob(
        id=new_uuid(),
        repo_id=repo_id,
        triggered_by=user_id,
        status=ScanStatus.QUEUED,
        mode=mode,
        branch=repo.default_branch,
    )
    db.add(job)
    await db.flush()

    # Enqueue the worker task
    try:
        from app.workers.queue import enqueue_scan
        await enqueue_scan(job.id)
    except Exception as e:
        logger.error("Failed to enqueue scan", job_id=job.id, error=str(e))
        # Still return the job — operator can retry via queue

    logger.info("Scan job created", job_id=job.id, repo_id=repo_id)
    return job


async def get_scan_job(db: AsyncSession, job_id: str, user_id: str) -> ScanJob:
    job = await db.scalar(
        select(ScanJob)
        .where(ScanJob.id == job_id)
        .options(selectinload(ScanJob.repo))
    )
    if not job:
        raise NotFoundError("Scan job not found.")
    # Verify access via workspace
    member = await db.scalar(
        select(WorkspaceMember).where(
            WorkspaceMember.workspace_id == job.repo.workspace_id,
            WorkspaceMember.user_id == user_id,
        )
    )
    if not member:
        raise ForbiddenError("You do not have access to this scan.")
    return job


async def list_scan_jobs(
    db: AsyncSession, repo_id: str, user_id: str, limit: int = 20
) -> list[ScanJob]:
    await _assert_repo_access(db, repo_id, user_id)
    result = await db.execute(
        select(ScanJob)
        .where(ScanJob.repo_id == repo_id)
        .order_by(ScanJob.created_at.desc())
        .limit(limit)
    )
    return list(result.scalars().all())


async def list_findings(db: AsyncSession, job_id: str, user_id: str):
    job = await get_scan_job(db, job_id, user_id)
    await db.refresh(job, ["findings"])
    return [f for f in job.findings if not f.suppressed]


async def cancel_scan(db: AsyncSession, job_id: str, user_id: str) -> ScanJob:
    job = await get_scan_job(db, job_id, user_id)
    if job.status not in (ScanStatus.QUEUED, ScanStatus.RUNNING):
        raise ForbiddenError(f"Cannot cancel a scan in '{job.status}' state.")
    job.status = ScanStatus.CANCELLED
    job.finished_at = datetime.now(timezone.utc)
    return job
