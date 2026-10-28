"""
User endpoints.

Purpose:
- User profile retrieval and update.
"""
from __future__ import annotations

from fastapi import APIRouter
from pydantic import BaseModel, Field, field_validator

from app.api.deps import CurrentUser, DBDep

router = APIRouter(prefix="/users", tags=["users"])


class UserOut(BaseModel):
    id: str
    email: str | None
    display_name: str | None
    avatar_url: str | None


class UpdateUserRequest(BaseModel):
    display_name: str | None = Field(default=None, max_length=200)
    avatar_url: str | None = Field(default=None, max_length=2000)

    @field_validator("avatar_url")
    @classmethod
    def _https_only(cls, v: str | None) -> str | None:
        # Rendered as an image for every member of every shared workspace:
        # no javascript:, data: or plain-http tracking URLs.
        if v is not None and not v.startswith("https://"):
            raise ValueError("avatar_url must be an https:// URL.")
        return v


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
