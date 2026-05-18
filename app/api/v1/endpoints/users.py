"""
User endpoints.

Purpose:
- User profile retrieval and update.
"""
from __future__ import annotations

from fastapi import APIRouter
from pydantic import BaseModel, EmailStr

from app.api.deps import CurrentUser, DBDep

router = APIRouter(prefix="/users", tags=["users"])


class UserOut(BaseModel):
    id: str
    email: str | None
    display_name: str | None
    avatar_url: str | None


class UpdateUserRequest(BaseModel):
    display_name: str | None = None
    avatar_url: str | None = None


@router.get("/me", response_model=UserOut)
async def get_me(current_user: CurrentUser):
    return UserOut(
        id=current_user.id,
        email=current_user.email,
        display_name=current_user.display_name,
        avatar_url=current_user.avatar_url,
    )


@router.patch("/me", response_model=UserOut)
async def update_me(body: UpdateUserRequest, current_user: CurrentUser, db: DBDep):
    if body.display_name is not None:
        current_user.display_name = body.display_name
    if body.avatar_url is not None:
        current_user.avatar_url = body.avatar_url
    return UserOut(
        id=current_user.id,
        email=current_user.email,
        display_name=current_user.display_name,
        avatar_url=current_user.avatar_url,
    )
