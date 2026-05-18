"""
AI usage and metering endpoints.

Purpose:
- Expose org-level AI usage stats.
- Read-only in v1.
"""
from __future__ import annotations

from fastapi import APIRouter
from sqlalchemy import select

from app.api.deps import CurrentUser, DBDep
from app.core.errors import ForbiddenError
from app.models.workspace import WorkspaceMember
from app.services.ai_usage_service import get_usage_summary

router = APIRouter(prefix="/workspaces/{workspace_id}/usage", tags=["usage"])


@router.get("")
async def get_workspace_usage(workspace_id: str, current_user: CurrentUser, db: DBDep):
    member = await db.scalar(
        select(WorkspaceMember).where(
            WorkspaceMember.workspace_id == workspace_id,
            WorkspaceMember.user_id == current_user.id,
        )
    )
    if not member or member.role not in ("owner", "admin"):
        raise ForbiddenError("Only workspace owners and admins can view usage stats.")
    return await get_usage_summary(db, workspace_id)
