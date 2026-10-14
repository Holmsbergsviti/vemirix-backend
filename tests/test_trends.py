"""
Workspace risk trend: the dashboard's "is it going down" line.
"""
from __future__ import annotations

from datetime import UTC, date, datetime, timedelta

import pytest
from httpx import AsyncClient

from app.services.trend_service import _Scan, build_points


def _scan(repo: str, at: datetime, crit: int = 0, high: int = 0, risk: int | None = 50,
          version: int | None = 2) -> _Scan:
    return _Scan(repo_id=repo, at=at, risk_score=risk, score_version=version,
                 critical=crit, high=high, medium=0, low=0, total=crit + high)


def _at(d: int, h: int = 12) -> datetime:
    return datetime(2026, 10, d, h, tzinfo=UTC)


def test_each_repo_counts_its_latest_scan_as_of_each_day():
    scans = [
        _scan("a", _at(1), crit=3),
        _scan("b", _at(2), high=4),
        _scan("a", _at(3), crit=1),
    ]
    pts = build_points(scans, date(2026, 10, 1), date(2026, 10, 4))
    assert [p.critical for p in pts] == [3, 3, 1, 1]
    assert [p.high for p in pts] == [0, 4, 4, 4]
    assert [p.repos_scanned for p in pts] == [1, 2, 2, 2]


def test_scans_before_the_window_seed_the_first_day():
    pts = build_points([_scan("a", _at(1), crit=2)], date(2026, 10, 5), date(2026, 10, 6))
    assert [p.critical for p in pts] == [2, 2]


def test_day_boundary_is_end_of_day_utc():
    pts = build_points(
        [_scan("a", _at(1), crit=5), _scan("a", _at(1, 23), crit=0)],
        date(2026, 10, 1), date(2026, 10, 1),
    )
    assert pts[0].critical == 0


def test_mixed_score_versions_drop_the_score_not_the_counts():
    scans = [_scan("a", _at(1), crit=1, risk=99, version=None),
             _scan("b", _at(2), high=1, risk=60, version=2)]
    pts = build_points(scans, date(2026, 10, 1), date(2026, 10, 2))
    assert (pts[0].max_risk, pts[0].score_version) == (99, None)
    assert pts[1].max_risk is None
    assert (pts[1].critical, pts[1].high) == (1, 1)


def test_no_scans_gives_empty_days():
    [p] = build_points([], date(2026, 10, 1), date(2026, 10, 1))
    assert (p.repos_scanned, p.total, p.max_risk) == (0, 0, None)


@pytest.mark.asyncio
async def test_trend_endpoint_ignores_failed_and_feature_branch_scans(
    client: AsyncClient, auth_headers, test_workspace, db_session
):
    from app.db.base import new_uuid
    from app.models.repo import Repo
    from app.models.scan_job import ScanJob

    repo = Repo(
        id=new_uuid(), workspace_id=test_workspace.id, github_repo_id=77777,
        full_name="test/trend", owner="test", name="trend",
        is_private=False, default_branch="main",
    )
    db_session.add(repo)
    await db_session.flush()
    now = datetime.now(UTC)
    # The feature-branch scan is the newest succeeded one, and must not count:
    # the line is about what is on the default branch.
    for days_ago, status, crit, branch in [
        (5, "succeeded", 4, "main"), (2, "succeeded", 1, None), (1, "failed", 0, "main"),
        (1, "succeeded", 9, "feature/x"),
    ]:
        db_session.add(ScanJob(
            id=new_uuid(), repo_id=repo.id, status=status, mode="standard", branch=branch,
            risk_score=90 if crit else None, score_version=2,
            findings_count=crit, critical_count=crit,
            finished_at=now - timedelta(days=days_ago),
        ))
    await db_session.commit()

    resp = await client.get(
        f"/api/v1/workspaces/{test_workspace.id}/trends?days=7", headers=auth_headers
    )
    assert resp.status_code == 200, resp.text
    pts = resp.json()
    assert len(pts) == 7
    assert pts[-1]["date"] == now.date().isoformat()
    assert [p["critical"] for p in pts] == [0, 4, 4, 4, 1, 1, 1]


@pytest.mark.asyncio
async def test_trend_endpoint_requires_membership(client: AsyncClient, test_workspace):
    resp = await client.post(
        "/api/v1/auth/register",
        json={"email": "outsider-trend@example.com", "password": "SecurePass1!",
              "display_name": "O"},
    )
    token = resp.json()["tokens"]["access_token"]
    resp = await client.get(
        f"/api/v1/workspaces/{test_workspace.id}/trends",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 403
