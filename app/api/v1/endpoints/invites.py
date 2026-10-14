"""
Opening an invitation link.

Purpose:
- Show what an invitation is for, and accept it as the signed-in user.

Separate from the workspace routes because the person opening the link is not
a member yet: everything here is addressed by the link's token, not by a
workspace they can already see.
"""
from __future__ import annotations

from fastapi import APIRouter
from pydantic import BaseModel

from app.api.deps import CurrentUser, DBDep
from app.api.v1.endpoints.workspaces import WorkspaceOut
from app.services import invite_service

router = APIRouter(prefix="/invites", tags=["invites"])


class InvitePreviewOut(BaseModel):
    workspace_id: str
    workspace_name: str
    role: str
    email: str
    invited_by: str | None
    expires_at: str
    already_member: bool


@router.get("/{token}", response_model=InvitePreviewOut)
async def get_invite(token: str, current_user: CurrentUser, db: DBDep):
    record, workspace, inviter = await invite_service.preview(db, token)
    member = await invite_service.membership(db, workspace.id, current_user.id)
    return InvitePreviewOut(
        workspace_id=workspace.id, workspace_name=workspace.name, role=record.role,
        email=record.email,
        invited_by=(inviter.display_name or inviter.email) if inviter else None,
        expires_at=record.expires_at.isoformat(), already_member=member is not None,
    )


@router.post("/{token}/accept", response_model=WorkspaceOut)
async def accept_invite(token: str, current_user: CurrentUser, db: DBDep):
    workspace, member = await invite_service.accept(db, token, current_user.id)
    return WorkspaceOut(
        id=workspace.id, name=workspace.name, slug=workspace.slug,
        type=workspace.type, role=member.role,
    )
