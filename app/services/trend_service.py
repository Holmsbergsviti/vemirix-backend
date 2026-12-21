"""
Workspace risk trend.

Purpose:
- Answer "is this workspace getting safer?" as one daily series, so the
  dashboard draws it from a single request instead of N history calls capped
  at 20 scans each.

How a day is counted:
- Each repository contributes the most recent *succeeded* scan finished on or
  before the end of that day (UTC). A repository with no such scan yet
  contributes nothing. A failed or cancelled scan never moves the line.
- The day's counts are the sums of those scans' severity counts: what was
  open across the workspace at the end of that day, as far as the scanners
  knew.
- Only scans of the repository's default branch count. A scan of a feature
  branch says what that branch would ship, not what is live, so it must not
  move the workspace's line.

Why counts lead and the score follows:
- `app/ai/risk_score.py` saturates on purpose (forty criticals and four both
  score 99), so it is the wrong place to look for remediation progress in
  bulk. The counts carry that without distortion. The worst score is still
  returned, but only for days on which every contributing scan used the same
  formula; on a mixed day it is None rather than a comparison of two scales.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.repo import Repo
from app.models.scan_job import ScanJob, ScanStatus
from app.services.repo_service import _assert_workspace_access

MAX_DAYS = 365


@dataclass
class TrendPoint:
    date: date
    repos_scanned: int
    critical: int
    high: int
    medium: int
    low: int
    total: int
    max_risk: int | None
    score_version: int | None


@dataclass
class _Scan:
    repo_id: str
    at: datetime
    risk_score: int | None
    score_version: int | None
    critical: int
    high: int
    medium: int
    low: int
    total: int


def _utc(dt: datetime) -> datetime:
    # SQLite hands back naive datetimes; Postgres hands back aware ones.
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def build_points(scans: list[_Scan], start: date, end: date) -> list[TrendPoint]:
    """One point per day from `start` to `end` inclusive. Pure, for tests."""
    ordered = sorted(scans, key=lambda s: s.at)
    latest: dict[str, _Scan] = {}
    points: list[TrendPoint] = []
    i = 0
    day = start
    while day <= end:
        cutoff = datetime.combine(day + timedelta(days=1), time.min, tzinfo=UTC)
        while i < len(ordered) and ordered[i].at < cutoff:
            latest[ordered[i].repo_id] = ordered[i]
            i += 1
        current = list(latest.values())
        versions = {s.score_version for s in current}
        scores = [s.risk_score for s in current if s.risk_score is not None]
        comparable = len(versions) == 1 and bool(scores)
        points.append(TrendPoint(
            date=day,
            repos_scanned=len(current),
            critical=sum(s.critical for s in current),
            high=sum(s.high for s in current),
            medium=sum(s.medium for s in current),
            low=sum(s.low for s in current),
            total=sum(s.total for s in current),
            max_risk=max(scores) if comparable else None,
            score_version=next(iter(versions)) if comparable else None,
        ))
        day += timedelta(days=1)
    return points


async def workspace_trend(
    db: AsyncSession, workspace_id: str, user_id: str, days: int, today: date | None = None
) -> list[TrendPoint]:
    await _assert_workspace_access(db, workspace_id, user_id)
    days = max(1, min(days, MAX_DAYS))
    end = today or datetime.now(UTC).date()
    start = end - timedelta(days=days - 1)

    # Every succeeded scan up to now, not just those inside the window: the
    # first day needs each repository's last scan from before it. Columns
    # only, so this stays cheap well past the history endpoint's 20 rows.
    rows = await db.execute(
        select(
            ScanJob.repo_id, ScanJob.finished_at, ScanJob.created_at,
            ScanJob.risk_score, ScanJob.score_version,
            ScanJob.critical_count, ScanJob.high_count,
            ScanJob.medium_count, ScanJob.low_count, ScanJob.findings_count,
        )
        .join(Repo, Repo.id == ScanJob.repo_id)
        .where(
            Repo.workspace_id == workspace_id,
            Repo.is_active.is_(True),
            ScanJob.status == ScanStatus.SUCCEEDED,
            or_(ScanJob.branch.is_(None), ScanJob.branch == Repo.default_branch),
            ScanJob.pr_number.is_(None),
        )
    )
    scans = [
        _Scan(
            repo_id=r.repo_id, at=_utc(r.finished_at or r.created_at),
            risk_score=r.risk_score, score_version=r.score_version,
            critical=r.critical_count, high=r.high_count,
            medium=r.medium_count, low=r.low_count, total=r.findings_count,
        )
        for r in rows
    ]
    return build_points(scans, start, end)
