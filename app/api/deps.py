"""
FastAPI dependencies.

Purpose:
- Common dependency injection helpers (current user, DB session, workspace access).
- Enforces auth and permission checks consistently across endpoints.
"""
from __future__ import annotations

from typing import Annotated, Any

from fastapi import Depends
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwt import PyJWTError as JWTError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import ForbiddenError, UnauthorizedError
from app.core.security import decode_claims
from app.db.session import get_db
from app.models.user import User
from app.models.workspace import WorkspaceMember
from app.services.auth_service import get_active_user
from app.services.session_service import ensure_session_valid

_bearer = HTTPBearer(auto_error=False)

DBDep = Annotated[AsyncSession, Depends(get_db)]


async def get_current_session(
    db: DBDep,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> tuple[User, dict[str, Any]]:
    """The signed-in user and their access token's claims (`sid` names the session)."""
    if not credentials:
        raise UnauthorizedError("Authentication required.")
    try:
        claims = decode_claims(credentials.credentials, "access")
    except JWTError:
        raise UnauthorizedError("Invalid or expired token.")
    user = await get_active_user(db, claims["sub"])
    await ensure_session_valid(db, user, claims)
    return user, claims


async def get_current_user(
    session: tuple[User, dict[str, Any]] = Depends(get_current_session),
) -> User:
    return session[0]


async def get_optional_user(
    db: DBDep,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> User | None:
    if not credentials:
        return None
    try:
        return (await get_current_session(db, credentials))[0]
    except UnauthorizedError:
        return None


CurrentSession = Annotated[tuple[User, dict[str, Any]], Depends(get_current_session)]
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
