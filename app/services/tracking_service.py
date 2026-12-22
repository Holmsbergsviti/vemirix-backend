"""
Finding assignment and status.

Purpose:
- Assign a finding to a workspace member and move it through
  open -> in progress -> fixed.
- Carry both over to later scans of the repository (findings are new rows on
  every scan, so the state is kept per repository, matched like a dismissal).
- Reopen a finding marked fixed when a later scan of the default branch still
  reports it.

Every function checks the acting user's workspace membership through
`get_scan_job`; an assignee must be a member of the same workspace.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import NotFoundError, ValidationError
from app.core.logging import get_logger
from app.db.base import new_uuid
from app.models.finding import Finding
from app.models.finding_tracking import FindingTracking, TrackingStatus
from app.models.scan_job import ScanJob
from app.models.user import User
from app.models.workspace import WorkspaceMember
from app.services import activity_service
from app.services.scan_service import get_scan_job
from app.services.suppression_service import suppression_key

logger = get_logger(__name__)

# Marks "not given" apart from an explicit null (unassign).
UNSET = object()


@dataclass
class Tracking:
    status: str = TrackingStatus.OPEN
    assignee_id: str | None = None
    assignee_name: str | None = None
    reopened: bool = False


def _key(f: Finding) -> str:
    return suppression_key(f.category, f.title, f.file_path)


def _utc(d: datetime | None) -> datetime | None:
    """SQLite hands back naive datetimes; Postgres aware ones. Compare as aware UTC."""
    if d is None:
        return None
    return d if d.tzinfo else d.replace(tzinfo=UTC)


async def _members(db: AsyncSession, workspace_id: str) -> dict[str, User]:
    rows = await db.execute(
        select(User).join(WorkspaceMember, WorkspaceMember.user_id == User.id)
        .where(WorkspaceMember.workspace_id == workspace_id)
    )
    return {u.id: u for u in rows.scalars().all()}


def _name(u: User) -> str:
    return u.display_name or u.email


async def tracking_for(
    db: AsyncSession, repo_id: str, workspace_id: str, findings: list[Finding],
) -> dict[str, Tracking]:
    """Status and assignee of each finding, by finding id. Untracked findings are open."""
    out = {f.id: Tracking() for f in findings}
    if not findings:
        return out
    rows = await db.execute(select(FindingTracking).where(FindingTracking.repo_id == repo_id))
    by_key = {t.match_key: t for t in rows.scalars().all()}
    if not by_key:
        return out
    members: dict[str, User] | None = None
    for f in findings:
        t = by_key.get(_key(f))
        if t is None:
            continue
        view = Tracking(status=t.status, reopened=t.reopened)
        if t.assignee_id:
            if members is None:
                members = await _members(db, workspace_id)
            # Someone who left the workspace is no longer shown as the owner.
            u = members.get(t.assignee_id)
            if u is not None:
                view.assignee_id, view.assignee_name = u.id, _name(u)
        out[f.id] = view
    return out


async def update(
    db: AsyncSession, scan_id: str, finding_id: str, user: User,
    status: str | None = None, assignee_id: object = UNSET,
) -> tuple[ScanJob, Finding, Tracking]:
    """
    Change a finding's status, its assignee, or both, for every scan of its
    repository. `assignee_id=None` unassigns; leave it UNSET to keep it.
    """
    job = await get_scan_job(db, scan_id, user.id)
    finding = await db.scalar(
        select(Finding).where(Finding.id == finding_id, Finding.scan_job_id == job.id)
    )
    if not finding:
        raise NotFoundError("Finding not found.")
    if status is not None and status not in TrackingStatus.ALL:
        raise ValidationError(f"status must be one of: {', '.join(TrackingStatus.ALL)}.")
    workspace_id = job.repo.workspace_id
    if assignee_id is not UNSET and assignee_id is not None:
        member = await db.scalar(
            select(WorkspaceMember).where(
                WorkspaceMember.workspace_id == workspace_id,
                WorkspaceMember.user_id == assignee_id,
            )
        )
        if member is None:
            raise ValidationError("Assign the finding to a member of this workspace.")

    key = _key(finding)
    record = await db.scalar(
        select(FindingTracking).where(
            FindingTracking.repo_id == job.repo_id, FindingTracking.match_key == key,
        )
    )
    if record is None:
        record = FindingTracking(
            id=new_uuid(), repo_id=job.repo_id, match_key=key, status=TrackingStatus.OPEN,
        )
        db.add(record)
    old_status, old_assignee = record.status, record.assignee_id
    if status is not None:
        if status == TrackingStatus.FIXED and record.status != TrackingStatus.FIXED:
            record.fixed_at = datetime.now(UTC)
        elif status != TrackingStatus.FIXED:
            record.fixed_at = None
        record.status = status
    if assignee_id is not UNSET:
        record.assignee_id = assignee_id  # type: ignore[assignment]
    record.reopened = False
    record.updated_by = user.id
    await db.flush()
    logger.info(
        "Finding tracking changed", scan_id=job.id, finding_id=finding.id,
        status=record.status, assignee=record.assignee_id, by=user.id,
    )
    view = (await tracking_for(db, job.repo_id, workspace_id, [finding]))[finding.id]
    if record.status != old_status:
        activity_service.record_finding(
            db, job, finding, "finding.status_changed", user=user, details={"status": record.status},
        )
    if record.assignee_id != old_assignee:
        activity_service.record_finding(
            db, job, finding, "finding.assigned", user=user,
            details={"assignee": view.assignee_name, "assignee_id": view.assignee_id},
        )
    return job, finding, view


async def reopen_seen(db: AsyncSession, job: ScanJob, default_branch: str | None) -> int:
    """
    Put findings marked fixed back to open when this scan still reports them.

    Only a full scan of the default branch counts: a feature-branch scan or a
    PR check says nothing about whether the fix landed. Only marks made before
    the scan started count, so a scan already running cannot undo a fresh one.
    Returns how many were reopened.
    """
    if job.pr_number or (job.branch and default_branch and job.branch != default_branch):
        return 0
    rows = await db.execute(
        select(FindingTracking).where(
            FindingTracking.repo_id == job.repo_id,
            FindingTracking.status == TrackingStatus.FIXED,
        )
    )
    fixed = {t.match_key: t for t in rows.scalars().all()}
    if not fixed:
        return 0
    started = _utc(job.created_at)
    found = await db.execute(
        select(Finding).where(Finding.scan_job_id == job.id, Finding.suppressed.is_(False))
    )
    count = 0
    for f in found.scalars().all():
        t = fixed.pop(_key(f), None)
        if t is None:
            continue
        marked = _utc(t.fixed_at)
        if marked and started and marked > started:
            continue
        t.status, t.reopened, t.fixed_at = TrackingStatus.OPEN, True, None
        count += 1
    if count:
        logger.info("Fixed findings reopened", job_id=job.id, count=count)
    return count
