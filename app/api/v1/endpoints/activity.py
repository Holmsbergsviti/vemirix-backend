"""
Workspace activity log endpoints.

Purpose:
- Who did what in the workspace, newest first, for owners and admins.
- Export for audits: CSV (opens in any spreadsheet) or JSON.
See app/services/activity_service.py.
"""
from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Query
from fastapi.responses import Response
from pydantic import BaseModel

from app.api.deps import CurrentUser, DBDep
from app.services import activity_service
from app.services.activity_service import CATEGORIES, MAX_PAGE, Filters

router = APIRouter(prefix="/workspaces/{workspace_id}/activity", tags=["activity"])


class ActorOut(BaseModel):
    # "user", "api_key" (acting as the user in `id`) or "system".
    kind: str
    id: str | None
    name: str


class TargetOut(BaseModel):
    type: str
    id: str | None
    name: str | None


class ActivityEventOut(BaseModel):
    id: str
    at: str
    action: str
    # auth | member | repo | scan | finding | settings
    category: str
    # What happened, without the actor: "connected acme/api".
    summary: str
    actor: ActorOut
    target: TargetOut | None
    details: dict


class ActivityPageOut(BaseModel):
    events: list[ActivityEventOut]
    # Pass as `before` for the next (older) page; null on the last page.
    next_cursor: str | None


def _utc(d: datetime | None) -> datetime | None:
    if d is None:
        return None
    return d if d.tzinfo else d.replace(tzinfo=UTC)


def _filters(category, actor_id, since, until) -> Filters:
    return Filters(category=category or None, actor_id=actor_id or None,
                   since=_utc(since), until=_utc(until))


_CATEGORY = Query(default=None, description=" | ".join(CATEGORIES))


@router.get("", response_model=ActivityPageOut)
async def list_activity(
    workspace_id: str,
    current_user: CurrentUser,
    db: DBDep,
    limit: int = Query(default=50, ge=1, le=MAX_PAGE),
    before: str | None = Query(default=None, max_length=36),
    category: str | None = _CATEGORY,
    actor_id: str | None = Query(default=None, max_length=36),
    since: datetime | None = None,
    until: datetime | None = None,
):
    """Newest first. Owners and admins only. Kept for a year."""
    events, cursor = await activity_service.list_events(
        db, workspace_id, current_user.id, _filters(category, actor_id, since, until),
        limit=limit, before=before,
    )
    return ActivityPageOut(
        events=[ActivityEventOut(**activity_service.event_dict(e)) for e in events],
        next_cursor=cursor,
    )


@router.get("/export")
async def export_activity(
    workspace_id: str,
    current_user: CurrentUser,
    db: DBDep,
    format: str = Query(default="csv", pattern="^(csv|json)$"),
    category: str | None = _CATEGORY,
    actor_id: str | None = Query(default=None, max_length=36),
    since: datetime | None = None,
    until: datetime | None = None,
):
    """
    Download the matching events (newest first, up to 50,000) as CSV or JSON.
    `X-Vemirix-Truncated: true` when there were more. The export is itself
    logged.
    """
    text, truncated = await activity_service.export_events(
        db, workspace_id, current_user, _filters(category, actor_id, since, until), format,
    )
    day = datetime.now(UTC).date().isoformat()
    return Response(
        content=text,
        media_type="text/csv; charset=utf-8" if format == "csv" else "application/json",
        headers={
            "Content-Disposition": f'attachment; filename="vemirix-activity-{day}.{format}"',
            "Cache-Control": "private, no-store",
            "X-Vemirix-Truncated": "true" if truncated else "false",
        },
    )
