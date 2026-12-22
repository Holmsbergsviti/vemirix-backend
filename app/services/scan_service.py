"""
Scan service.

Purpose:
- Create scan jobs, get status, list findings, cancel scans.
- Enqueues the scan task to the ARQ worker queue.
- Admission control: refuse work that exceeds the workspace's plan BEFORE any
  of it is started.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.config import settings
from app.core.errors import (
    ForbiddenError,
    GitHubAuthError,
    NotFoundError,
    PlanLimitError,
    RateLimitError,
    ValidationError,
)
from app.core.logging import get_logger
from app.core.modes import DEFAULT_MODE, MODES, ai_configured, unavailable_reason
from app.core.plans import ScanBudget, get_budget
from app.db.base import new_uuid
from app.models.repo import Repo
from app.models.scan_architecture import ScanArchitecture
from app.models.scan_job import ScanJob, ScanStatus
from app.models.user import User
from app.models.workspace import WorkspaceMember
from app.services import activity_service
from app.services.github_service import GitHubService
from app.services.github_tokens import workspace_token

logger = get_logger(__name__)

# The worker kills a scan that runs longer than this (ARQ `job_timeout`).
SCAN_JOB_TIMEOUT_SECONDS = 3600
# A scan still "running" this long after it started has no worker behind it:
# the worker was restarted or died mid-scan. Past the job timeout, with margin.
STALE_RUNNING_AFTER = timedelta(seconds=SCAN_JOB_TIMEOUT_SECONDS) + timedelta(minutes=10)
# A scan still "queued" this long after it was created was lost from the queue
# (Redis flushed, enqueue lost). A healthy queue starts one in minutes.
STALE_QUEUED_AFTER = timedelta(hours=6)


async def _assert_repo_access(db: AsyncSession, repo_id: str, user_id: str) -> Repo:
    repo = await db.scalar(select(Repo).where(Repo.id == repo_id, Repo.is_active.is_(True)))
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


# ── Branches ───────────────────────────────────────────────────────────────

# The characters git allows in a branch name that are also safe to hand to
# `git clone --branch` and to put in a URL path. Stricter than git itself.
_BRANCH_CHARS = re.compile(r"^[A-Za-z0-9._/+-]+$")


def validate_branch_name(branch: str) -> str:
    """Return the branch name, or refuse one git would reject or that could pose as an option."""
    name = branch.strip()
    if (
        not name
        or len(name) > 200
        or not _BRANCH_CHARS.match(name)
        or name.startswith(("-", "/", "."))
        or name.endswith(("/", ".", ".lock"))
        or ".." in name
        or "//" in name
        or "/." in name
    ):
        raise ValidationError(f"{branch!r} is not a valid branch name.")
    return name


async def list_branches(db: AsyncSession, repo_id: str, user_id: str) -> tuple[Repo, list[dict]]:
    """The repository's branches from GitHub, default branch first."""
    repo = await _assert_repo_access(db, repo_id, user_id)
    token = await _resolve_github_token(db, repo.workspace_id)
    if not token:
        raise GitHubAuthError(
            "No workspace member has a working GitHub connection. Sign in with GitHub to reconnect."
        )
    async with GitHubService() as gh:
        branches = await gh.list_branches(token, repo.owner, repo.name)
    names = [b["name"] for b in branches if b.get("name")]
    protected = {b["name"] for b in branches if b.get("protected")}
    names.sort(key=lambda n: (n != repo.default_branch, n.lower()))
    return repo, [{"name": n, "protected": n in protected} for n in names]


async def _assert_branch_exists(db: AsyncSession, repo: Repo, branch: str) -> None:
    """
    Refuse a branch GitHub says does not exist, before anything is queued.

    Fail-open for the same reason as the size check: if GitHub cannot be asked,
    the clone will report a missing branch clearly enough.
    """
    token = await _resolve_github_token(db, repo.workspace_id)
    if not token:
        return
    try:
        async with GitHubService() as gh:
            exists = await gh.branch_exists(token, repo.owner, repo.name, branch)
    except Exception as e:  # noqa: BLE001 — any failure here must not block the scan
        logger.warning("Could not check branch; allowing scan", repo_id=repo.id, error=str(e))
        return
    if not exists:
        raise NotFoundError(f"{repo.full_name} has no branch named {branch!r}.")


# ── Admission control ──────────────────────────────────────────────────────


async def _resolve_github_token(db: AsyncSession, workspace_id: str) -> str | None:
    """Any workspace member's usable GitHub token (see `github_tokens.workspace_token`)."""
    return await workspace_token(db, workspace_id)


async def _enforce_repo_size(db: AsyncSession, repo: Repo, budget: ScanBudget) -> None:
    """
    Refuse an oversized repository before anything is enqueued.

    This is the highest-leverage limit in the system. Work refused costs
    nothing; work started costs clone bandwidth, disk and scanner CPU even when
    it is abandoned halfway. GitHub reports repository size on the repo object,
    so the check is a single API call against a number we already know.

    Deliberately fail-open: if the size cannot be determined — GitHub is down,
    the token has been revoked, the response shape changed — the scan proceeds
    and the reason is logged. An availability problem at GitHub must not become
    an outage for a paying customer, and the per-scanner limits downstream
    still bound the damage.
    """
    token = await _resolve_github_token(db, repo.workspace_id)
    if not token:
        logger.info("No GitHub token for workspace; skipping size check", repo_id=repo.id)
        return

    try:
        async with GitHubService() as gh:
            meta = await gh.get_repo(token, repo.owner, repo.name)
        size_kb = int(meta.get("size") or 0)
    except Exception as e:  # noqa: BLE001 — any failure here must not block the scan
        logger.warning(
            "Could not determine repository size; allowing scan",
            repo_id=repo.id,
            error=str(e),
        )
        return

    if size_kb > budget.max_repo_kb:
        logger.info(
            "Scan refused: repository exceeds plan limit",
            repo_id=repo.id,
            size_kb=size_kb,
            limit_kb=budget.max_repo_kb,
            plan=budget.plan,
        )
        raise PlanLimitError(
            f"{repo.full_name} is {size_kb / 1024:.0f} MB. The {budget.plan} plan "
            f"scans repositories up to {budget.repo_limit_human}.",
            detail={
                "repo_size_kb": size_kb,
                "limit_kb": budget.max_repo_kb,
                "plan": budget.plan,
            },
        )


async def fail_stale_jobs(db: AsyncSession, workspace_id: str | None = None) -> int:
    """
    Mark scans that can no longer finish as failed, and return how many.

    A scan whose worker died stays "running" (or "queued", if it was lost from
    the queue) forever, and the concurrency limits below count it, so one lost
    scan blocks its repository for good. This runs before every admission check
    and periodically from the worker (see app/workers/runner.py).
    """
    now = datetime.now(UTC)
    stale = or_(
        (ScanJob.status == ScanStatus.RUNNING) & (ScanJob.started_at < now - STALE_RUNNING_AFTER),
        (ScanJob.status == ScanStatus.QUEUED) & (ScanJob.created_at < now - STALE_QUEUED_AFTER),
    )
    stmt = (
        update(ScanJob)
        .where(stale)
        .values(
            status=ScanStatus.FAILED,
            finished_at=now,
            error_message="The scan stopped without finishing. Run it again.",
        )
        .execution_options(synchronize_session=False)
    )
    if workspace_id is not None:
        in_workspace = select(Repo.id).where(Repo.workspace_id == workspace_id)
        stmt = stmt.where(ScanJob.repo_id.in_(in_workspace))
    result = await db.execute(stmt)
    if result.rowcount:
        logger.warning("Stale scans marked failed", count=result.rowcount, workspace_id=workspace_id)
    return result.rowcount or 0


async def _enforce_concurrency(db: AsyncSession, repo: Repo) -> None:
    """
    One scan at a time per repository, and a cap per workspace.

    The per-workspace cap is what stops a queue-flooding pattern — free scans
    are cheap individually and expensive in aggregate, and a full queue delays
    paying customers.
    """
    await fail_stale_jobs(db, repo.workspace_id)
    # Pull request checks have their own cap (pr_check_service) and never
    # stop someone from scanning by hand.
    active_here = await db.scalar(
        select(ScanJob).where(
            ScanJob.repo_id == repo.id,
            ScanJob.pr_number.is_(None),
            ScanJob.status.in_([ScanStatus.QUEUED, ScanStatus.RUNNING]),
        ).limit(1)
    )
    if active_here:
        raise RateLimitError("A scan is already running for this repository.")

    active_in_workspace = await db.scalar(
        select(func.count(ScanJob.id))
        .join(Repo, Repo.id == ScanJob.repo_id)
        .where(
            Repo.workspace_id == repo.workspace_id,
            ScanJob.pr_number.is_(None),
            ScanJob.status.in_([ScanStatus.QUEUED, ScanStatus.RUNNING]),
        )
    )
    limit = settings.max_concurrent_scans_per_workspace
    if (active_in_workspace or 0) >= limit:
        raise RateLimitError(
            f"This workspace already has {limit} scans in progress. "
            "Wait for one to finish, or cancel it."
        )


# ── Job lifecycle ──────────────────────────────────────────────────────────


async def create_scan_job(
    db: AsyncSession,
    repo_id: str,
    user_id: str,
    mode: str = DEFAULT_MODE,
    branch: str | None = None,
    base_ref: str | None = None,
    api_key_id: str | None = None,
    scheduled: bool = False,
) -> ScanJob:
    """`scheduled`: started by the repository's scan schedule, as `user_id`."""
    repo = await _assert_repo_access(db, repo_id, user_id)
    spec = MODES.get(mode)
    if spec is None:
        raise ValidationError(f"{mode!r} is not a scan mode. Use one of: {', '.join(MODES)}.")
    branch = validate_branch_name(branch) if branch else repo.default_branch

    # A diff-only mode (pr) needs a base to compare against. Default it to the
    # repository's default branch, and refuse a scan that would diff a branch
    # against itself -- that has nothing new to report.
    if spec.diff_only:
        base_ref = validate_branch_name(base_ref) if base_ref else repo.default_branch
        if base_ref == branch:
            raise ValidationError(
                f"{spec.label} mode compares a branch against a different base; "
                f"{branch!r} is also the base. Scan another branch, or set a different base."
            )
    else:
        base_ref = None

    # Workspace.plan does not exist yet, so every workspace gets the configured
    # default. When the column lands this becomes `workspace.plan`.
    budget = get_budget(settings.default_plan)

    reason = unavailable_reason(spec, budget)
    if reason:
        # Live disabled and "deep needs an AI provider" are server-configuration
        # facts, not plan limits: a bigger plan would not change them, so they
        # are a 422, not a 402. Only "deep is not in your plan" is a plan limit.
        if (spec.active_web and not settings.live_scans_enabled) or not ai_configured():
            raise ValidationError(reason)
        raise PlanLimitError(reason, detail={"mode": mode, "plan": budget.plan})

    await _enforce_concurrency(db, repo)
    await _enforce_repo_size(db, repo, budget)
    if branch != repo.default_branch:
        await _assert_branch_exists(db, repo, branch)
    if base_ref and base_ref != repo.default_branch:
        await _assert_branch_exists(db, repo, base_ref)

    job = ScanJob(
        id=new_uuid(),
        repo_id=repo_id,
        triggered_by=user_id,
        status=ScanStatus.QUEUED,
        mode=mode,
        branch=branch,
        base_ref=base_ref,
        api_key_id=api_key_id,
    )
    db.add(job)
    await _record_start(db, repo, job, user_id, api_key_id, scheduled)
    # Commit before enqueueing. The worker reads the job in its own session and
    # can pick it up within milliseconds; committed only at the end of the
    # request, the row might not exist yet when it looks, and the scan would
    # be dropped as "not found" and sit "queued" forever.
    await db.commit()

    try:
        from app.workers.queue import enqueue_scan
        await enqueue_scan(job.id)
    except Exception as e:
        # Nothing will ever pick this job up, and a queued job blocks new scans
        # of the repository. Say so now rather than leave it queued.
        logger.error("Failed to enqueue scan", job_id=job.id, error=str(e))
        job.status = ScanStatus.FAILED
        job.finished_at = datetime.now(UTC)
        job.error_message = "The scan could not be queued. Try again in a minute."
        await db.commit()
        return job

    logger.info(
        "Scan job created", job_id=job.id, repo_id=repo_id, branch=branch, mode=mode,
        base_ref=base_ref, plan=budget.plan,
    )
    return job


async def _record_start(
    db: AsyncSession, repo: Repo, job: ScanJob, user_id: str,
    api_key_id: str | None, scheduled: bool,
) -> None:
    from app.models.api_key import ApiKey

    user = await db.get(User, user_id)
    key = await db.get(ApiKey, api_key_id) if api_key_id else None
    details = {"mode": job.mode, "branch": job.branch, "base": job.base_ref, "scan_id": job.id}
    if scheduled:
        actor = {"system": "Scheduled scan"}
        details["run_as"] = activity_service.user_name(user) if user else None
    else:
        actor = {"user": user, "key": key}
    activity_service.record(
        db, repo.workspace_id, "scan.started", target_type="repo", target_id=repo.id,
        target_name=repo.full_name, details=details, **actor,
    )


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


async def get_scan_architecture(db: AsyncSession, job_id: str, user_id: str) -> ScanArchitecture:
    """The scan's architecture map. 404 when the scan has none (ArchLens did not run)."""
    job = await get_scan_job(db, job_id, user_id)
    arch = await db.scalar(select(ScanArchitecture).where(ScanArchitecture.scan_job_id == job.id))
    if arch is None:
        raise NotFoundError("This scan has no architecture map.")
    return arch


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


async def list_findings(
    db: AsyncSession, job_id: str, user_id: str, include_suppressed: bool = False,
):
    job = await get_scan_job(db, job_id, user_id)
    await db.refresh(job, ["findings"])
    return [f for f in job.findings if include_suppressed or not f.suppressed]


@dataclass
class ScanComparison:
    """What changed between a baseline scan and this one, by finding fingerprint."""

    job: ScanJob
    baseline: ScanJob | None
    new: list
    fixed: list
    unchanged: int


async def compare_scan(
    db: AsyncSession, job_id: str, user_id: str, against: str | None = None
) -> ScanComparison:
    """
    New, fixed and unchanged findings against an earlier scan of the repository.

    The baseline is `against` (any succeeded scan of the same repository), or
    by default the newest succeeded scan of the same branch before this one.
    With none, every finding counts as new. Dismissed findings count in neither.
    """
    job = await get_scan_job(db, job_id, user_id)
    if job.status != ScanStatus.SUCCEEDED:
        raise ValidationError("Only a finished scan can be compared.")

    if against:
        baseline = await db.scalar(select(ScanJob).where(ScanJob.id == against))
        # Same repository only: access to one repo says nothing about another.
        if not baseline or baseline.repo_id != job.repo_id:
            raise NotFoundError("Scan to compare against not found.")
        if baseline.status != ScanStatus.SUCCEEDED:
            raise ValidationError("Only a finished scan can be compared against.")
        if baseline.id == job.id:
            raise ValidationError("A scan cannot be compared with itself.")
    else:
        query = select(ScanJob).where(
            ScanJob.repo_id == job.repo_id,
            ScanJob.status == ScanStatus.SUCCEEDED,
            ScanJob.created_at < job.created_at,
        )
        query = query.where(
            ScanJob.branch.is_(None) if job.branch is None else ScanJob.branch == job.branch,
            # A PR check compares with the previous check of the same PR; any
            # other scan never with a PR check, which holds only a diff.
            ScanJob.pr_number.is_(None) if job.pr_number is None
            else ScanJob.pr_number == job.pr_number,
        )
        baseline = await db.scalar(query.order_by(ScanJob.created_at.desc()).limit(1))

    now = await list_findings(db, job_id, user_id)
    before = await list_findings(db, baseline.id, user_id) if baseline else []
    seen_now = {f.fingerprint for f in now}
    seen_before = {f.fingerprint for f in before}
    return ScanComparison(
        job=job,
        baseline=baseline,
        new=[f for f in now if f.fingerprint not in seen_before],
        fixed=[f for f in before if f.fingerprint not in seen_now],
        unchanged=len([f for f in now if f.fingerprint in seen_before]),
    )


async def cancel_scan(db: AsyncSession, job_id: str, user_id: str, key=None) -> ScanJob:
    """`key`: the API key acting for `user_id`, for the activity log."""
    job = await get_scan_job(db, job_id, user_id)
    if job.status not in (ScanStatus.QUEUED, ScanStatus.RUNNING):
        raise ForbiddenError(f"Cannot cancel a scan in '{job.status}' state.")
    job.status = ScanStatus.CANCELLED
    job.finished_at = datetime.now(UTC)
    activity_service.record(
        db, job.repo.workspace_id, "scan.cancelled", user=await db.get(User, user_id), key=key,
        target_type="repo", target_id=job.repo_id, target_name=job.repo.full_name,
        details={"scan_id": job.id, "branch": job.branch},
    )
    return job
