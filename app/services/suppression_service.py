"""
Finding suppression service.

Purpose:
- Dismiss a finding (false positive / accepted risk) or restore it, and
  rescore its scan.
- Keep the dismissal for the repository, so later scans apply it.
- List and remove a repository's dismissals.

Before this, a finding could only be suppressed by the AI triage agent. A
person who knew a finding was wrong had no way to say so, and it came back,
counted in the score, on every scan.
"""
from __future__ import annotations

import hashlib

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.risk_score import compute_risk_score
from app.core.errors import NotFoundError, ValidationError
from app.core.logging import get_logger
from app.db.base import new_uuid
from app.models.api_key import ApiKey
from app.models.finding import Finding
from app.models.finding_suppression import FindingSuppression
from app.models.repo import Repo
from app.models.scan_job import ScanJob, ScanStatus
from app.models.user import User
from app.services import activity_service
from app.services.repo_service import get_repo
from app.services.scan_service import get_scan_job

logger = get_logger(__name__)

KINDS = {"false_positive": "a false positive", "accepted_risk": "an accepted risk"}


def suppression_key(category: str, title: str, file_path: str | None) -> str:
    return hashlib.sha256(f"{category}|{title}|{file_path or ''}".encode()).hexdigest()


def _reason_text(kind: str, who: str | None, reason: str | None) -> str:
    text = f"Dismissed as {KINDS[kind]}"
    if who:
        text += f" by {who}"
    return f"{text}: {reason}" if reason else text


async def rescore(db: AsyncSession, job: ScanJob) -> None:
    """Recompute a finished scan's score and counts from its unsuppressed findings."""
    if job.status != ScanStatus.SUCCEEDED:
        return
    await db.flush()
    rows = await db.execute(
        select(Finding).where(Finding.scan_job_id == job.id, Finding.suppressed.is_(False))
    )
    active = list(rows.scalars().all())
    bd = compute_risk_score(active)
    job.risk_score = bd.score
    job.score_version = bd.score_version
    job.findings_count = len(active)
    job.critical_count = bd.critical_count
    job.high_count = bd.high_count
    job.medium_count = bd.medium_count
    job.low_count = bd.low_count
    job.info_count = bd.info_count


async def _finding(db: AsyncSession, scan_id: str, finding_id: str, user_id: str) -> tuple[ScanJob, Finding]:
    job = await get_scan_job(db, scan_id, user_id)
    finding = await db.scalar(
        select(Finding).where(Finding.id == finding_id, Finding.scan_job_id == job.id)
    )
    if not finding:
        raise NotFoundError("Finding not found.")
    return job, finding


def _who(user: User, via: str | None) -> str:
    name = user.display_name or user.email
    return f"{name} via {via}" if via else name


async def suppress(
    db: AsyncSession, scan_id: str, finding_id: str, user: User, kind: str, reason: str | None,
    via: str | None = None, api_key: ApiKey | None = None,
) -> tuple[ScanJob, Finding]:
    """`via` names what acted for `user`, e.g. an API key, in the shown reason."""
    if kind not in KINDS:
        raise ValidationError(f"kind must be one of: {', '.join(KINDS)}.")
    job, finding = await _finding(db, scan_id, finding_id, user.id)
    key = suppression_key(finding.category, finding.title, finding.file_path)

    record = await db.scalar(
        select(FindingSuppression).where(
            FindingSuppression.repo_id == job.repo_id, FindingSuppression.match_key == key,
        )
    )
    if record is None:
        record = FindingSuppression(
            id=new_uuid(), repo_id=job.repo_id, match_key=key, category=finding.category,
            title=finding.title[:500], file_path=finding.file_path,
            kind=kind, reason=reason, created_by=user.id,
        )
        db.add(record)
    else:
        record.kind, record.reason, record.created_by = kind, reason, user.id

    finding.suppressed = True
    finding.suppressed_reason = _reason_text(kind, _who(user, via), reason)
    await rescore(db, job)
    activity_service.record_finding(
        db, job, finding, "finding.dismissed", user=user, key=api_key, details={"kind": kind},
    )
    logger.info("Finding dismissed", scan_id=job.id, finding_id=finding.id, kind=kind, by=user.id, via=via)
    return job, finding


async def restore(
    db: AsyncSession, scan_id: str, finding_id: str, user: User, api_key: ApiKey | None = None,
) -> tuple[ScanJob, Finding]:
    """Count a dismissed finding again (including one the AI triage agent dismissed)."""
    job, finding = await _finding(db, scan_id, finding_id, user.id)
    record = await db.scalar(
        select(FindingSuppression).where(
            FindingSuppression.repo_id == job.repo_id,
            FindingSuppression.match_key
            == suppression_key(finding.category, finding.title, finding.file_path),
        )
    )
    if record is not None:
        await db.delete(record)
    finding.suppressed = False
    finding.suppressed_reason = None
    await rescore(db, job)
    activity_service.record_finding(db, job, finding, "finding.restored", user=user, key=api_key)
    logger.info("Finding restored", scan_id=job.id, finding_id=finding.id, by=user.id)
    return job, finding


async def list_for_repo(
    db: AsyncSession, workspace_id: str, repo_id: str, user_id: str,
) -> list[FindingSuppression]:
    repo = await get_repo(db, workspace_id, repo_id, user_id)
    rows = await db.execute(
        select(FindingSuppression)
        .where(FindingSuppression.repo_id == repo.id)
        .order_by(FindingSuppression.created_at.desc())
    )
    return list(rows.scalars().all())


async def remove(
    db: AsyncSession, workspace_id: str, repo_id: str, suppression_id: str, user_id: str,
) -> None:
    """Stop applying a dismissal to future scans. Past scans keep what they showed."""
    repo = await get_repo(db, workspace_id, repo_id, user_id)
    record = await db.scalar(
        select(FindingSuppression).where(
            FindingSuppression.id == suppression_id, FindingSuppression.repo_id == repo.id,
        )
    )
    if not record:
        raise NotFoundError("Dismissal not found.")
    await activity_service.record_by_id(
        db, repo.workspace_id, "finding.restored", user_id, target_type="finding",
        target_name=record.title, details={"repo": repo.full_name, "file": record.file_path},
    )
    await db.delete(record)


async def apply_to_findings(db: AsyncSession, repo: Repo, findings: list) -> int:
    """
    Mark findings that match a dismissal for `repo` as suppressed, in place.

    Called by the worker before scoring and AI triage, so a dismissed finding
    neither counts nor costs a model call. Returns how many were suppressed.
    """
    rows = await db.execute(select(FindingSuppression).where(FindingSuppression.repo_id == repo.id))
    by_key = {s.match_key: s for s in rows.scalars().all()}
    if not by_key:
        return 0
    users: dict[str, User | None] = {}
    count = 0
    for f in findings:
        if f.suppressed:
            continue
        record = by_key.get(suppression_key(f.category, f.title, f.file_path))
        if record is None:
            continue
        if record.created_by and record.created_by not in users:
            users[record.created_by] = await db.get(User, record.created_by)
        who = users.get(record.created_by) if record.created_by else None
        f.suppressed = True
        f.suppressed_reason = _reason_text(
            record.kind, (who.display_name or who.email) if who else None, record.reason,
        )
        count += 1
    return count
