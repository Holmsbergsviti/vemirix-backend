"""
Workspace/Organization endpoints.

Purpose:
- Create and manage workspaces.
- Invite members, manage roles.
"""
from __future__ import annotations

from fastapi import APIRouter
from pydantic import BaseModel, Field
from sqlalchemy import select

from app.api.deps import CurrentUser, DBDep, require_workspace_role
from app.core.errors import ConflictError, NotFoundError
from app.db.base import new_uuid
from app.models.user import User
from app.models.workspace import Workspace, WorkspaceMember

router = APIRouter(prefix="/workspaces", tags=["workspaces"])


class WorkspaceOut(BaseModel):
    id: str
    name: str
    slug: str
    type: str
    role: str | None = None


class MemberOut(BaseModel):
    user_id: str
    email: str | None
    display_name: str | None
    role: str


class InviteMemberRequest(BaseModel):
    user_email: str
    role: str = Field(default="member", pattern="^(admin|member)$")


class UpdateRoleRequest(BaseModel):
    role: str = Field(pattern="^(admin|member)$")


@router.get("", response_model=list[WorkspaceOut])
async def list_workspaces(current_user: CurrentUser, db: DBDep):
    memberships = await db.execute(
        select(WorkspaceMember).where(WorkspaceMember.user_id == current_user.id)
    )
    result = []
    for m in memberships.scalars():
        ws = await db.get(Workspace, m.workspace_id)
        if ws and ws.is_active:
            result.append(WorkspaceOut(id=ws.id, name=ws.name, slug=ws.slug, type=ws.type, role=m.role))
    return result


@router.get("/{workspace_id}", response_model=WorkspaceOut)
async def get_workspace(workspace_id: str, current_user: CurrentUser, db: DBDep):
    member = await db.scalar(
        select(WorkspaceMember).where(
            WorkspaceMember.workspace_id == workspace_id,
            WorkspaceMember.user_id == current_user.id,
        )
    )
    if not member:
        raise NotFoundError("Workspace not found.")
    ws = await db.get(Workspace, workspace_id)
    if not ws:
        raise NotFoundError("Workspace not found.")
    return WorkspaceOut(id=ws.id, name=ws.name, slug=ws.slug, type=ws.type, role=member.role)


@router.get("/{workspace_id}/members", response_model=list[MemberOut])
async def list_members(workspace_id: str, current_user: CurrentUser, db: DBDep):
    # Verify access
    member = await db.scalar(
        select(WorkspaceMember).where(
            WorkspaceMember.workspace_id == workspace_id,
            WorkspaceMember.user_id == current_user.id,
        )
    )
    if not member:
        raise NotFoundError("Workspace not found.")

    members = await db.execute(
        select(WorkspaceMember).where(WorkspaceMember.workspace_id == workspace_id)
    )
    result = []
    for m in members.scalars():
        user = await db.get(User, m.user_id)
        result.append(MemberOut(
            user_id=m.user_id,
            email=user.email if user else None,
            display_name=user.display_name if user else None,
            role=m.role,
        ))
    return result


@router.post("/{workspace_id}/members", response_model=MemberOut, status_code=201)
async def invite_member(
    workspace_id: str,
    body: InviteMemberRequest,
    current_user: CurrentUser,
    db: DBDep,
):
    # Must be owner or admin to invite
    requester = await db.scalar(
        select(WorkspaceMember).where(
            WorkspaceMember.workspace_id == workspace_id,
            WorkspaceMember.user_id == current_user.id,
        )
    )
    if not requester or requester.role not in ("owner", "admin"):
        from app.core.errors import ForbiddenError
        raise ForbiddenError("Only owners and admins can invite members.")

    invitee = await db.scalar(select(User).where(User.email == body.user_email.lower()))
    if not invitee:
        raise NotFoundError("No user found with that email address.")

    existing = await db.scalar(
        select(WorkspaceMember).where(
            WorkspaceMember.workspace_id == workspace_id,
            WorkspaceMember.user_id == invitee.id,
        )
    )
    if existing:
        raise ConflictError("User is already a member of this workspace.")

    new_member = WorkspaceMember(
        id=new_uuid(), workspace_id=workspace_id, user_id=invitee.id, role=body.role
    )
    db.add(new_member)
    return MemberOut(
        user_id=invitee.id, email=invitee.email, display_name=invitee.display_name, role=body.role
    )


@router.patch("/{workspace_id}/members/{user_id}", response_model=MemberOut)
async def update_member_role(
    workspace_id: str,
    user_id: str,
    body: UpdateRoleRequest,
    current_user: CurrentUser,
    db: DBDep,
):
    requester = await db.scalar(
        select(WorkspaceMember).where(
            WorkspaceMember.workspace_id == workspace_id,
            WorkspaceMember.user_id == current_user.id,
        )
    )
    if not requester or requester.role not in ("owner", "admin"):
        from app.core.errors import ForbiddenError
        raise ForbiddenError("Only owners and admins can change roles.")

    target = await db.scalar(
        select(WorkspaceMember).where(
            WorkspaceMember.workspace_id == workspace_id,
            WorkspaceMember.user_id == user_id,
        )
    )
    if not target:
        raise NotFoundError("Member not found.")
    if target.role == "owner":
        from app.core.errors import ForbiddenError
        raise ForbiddenError("Cannot change the role of the workspace owner.")

    target.role = body.role
    user = await db.get(User, user_id)
    return MemberOut(
        user_id=user_id, email=user.email if user else None,
        display_name=user.display_name if user else None, role=body.role
    )
