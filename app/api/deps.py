"""
FastAPI dependencies.

Purpose:
- Common dependency injection helpers (current user, DB session, workspace access).
- Enforces auth and permission checks consistently across endpoints.
"""
from __future__ import annotations

from typing import Annotated

from fastapi import Depends
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import ForbiddenError, UnauthorizedError
from app.core.security import decode_access_token
from app.db.session import get_db
from app.models.user import User
from app.models.workspace import WorkspaceMember
from app.services.auth_service import get_active_user

_bearer = HTTPBearer(auto_error=False)

DBDep = Annotated[AsyncSession, Depends(get_db)]


async def get_current_user(
    db: DBDep,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> User:
    if not credentials:
        raise UnauthorizedError("Authentication required.")
    try:
        user_id = decode_access_token(credentials.credentials)
    except JWTError:
        raise UnauthorizedError("Invalid or expired token.")
    return await get_active_user(db, user_id)


async def get_optional_user(
    db: DBDep,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> User | None:
    if not credentials:
        return None
    try:
        user_id = decode_access_token(credentials.credentials)
        return await get_active_user(db, user_id)
    except (JWTError, UnauthorizedError):
        return None


CurrentUser = Annotated[User, Depends(get_current_user)]
OptionalUser = Annotated[User | None, Depends(get_optional_user)]


def require_workspace_role(*roles: str):
    """Dependency factory: asserts the current user has one of the given roles in the workspace."""
    async def _check(
        workspace_id: str,
        current_user: CurrentUser,
        db: DBDep,
    ) -> WorkspaceMember:
        from sqlalchemy import select
        member = await db.scalar(
            select(WorkspaceMember).where(
                WorkspaceMember.workspace_id == workspace_id,
                WorkspaceMember.user_id == current_user.id,
            )
        )
        if not member:
            raise ForbiddenError("You are not a member of this workspace.")
        if roles and member.role not in roles:
            raise ForbiddenError(f"This action requires one of these roles: {', '.join(roles)}.")
        return member
    return _check
