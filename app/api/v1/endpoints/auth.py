"""
Authentication endpoints.

Purpose:
- GitHub OAuth login/callback + email/password flows.
- Token issuance, refresh, and logout.
"""
from __future__ import annotations

import secrets

from fastapi import APIRouter, Response
from pydantic import BaseModel, EmailStr, Field

from app.api.deps import CurrentUser, DBDep
from app.core.errors import UnauthorizedError
from app.core.security import TokenPair, decode_refresh_token, issue_token_pair
from app.services.auth_service import (
    exchange_github_code,
    login_with_password,
    register_with_password,
)
from app.services.github_service import GitHubService

router = APIRouter(prefix="/auth", tags=["auth"])

# ── Request/Response schemas ───────────────────────────────────────────────────


class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)
    display_name: str | None = Field(default=None, max_length=200)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class RefreshRequest(BaseModel):
    refresh_token: str


class UserOut(BaseModel):
    id: str
    email: str | None
    display_name: str | None
    avatar_url: str | None


class AuthResponse(BaseModel):
    user: UserOut
    tokens: TokenPair
    is_new: bool = False


# ── Endpoints ──────────────────────────────────────────────────────────────────


@router.post("/register", response_model=AuthResponse, status_code=201)
async def register(body: RegisterRequest, db: DBDep):
    user, tokens = await register_with_password(db, body.email, body.password, body.display_name)
    return AuthResponse(
        user=UserOut(id=user.id, email=user.email, display_name=user.display_name, avatar_url=user.avatar_url),
        tokens=tokens,
        is_new=True,
    )


@router.post("/login", response_model=AuthResponse)
async def login(body: LoginRequest, db: DBDep):
    user, tokens = await login_with_password(db, body.email, body.password)
    return AuthResponse(
        user=UserOut(id=user.id, email=user.email, display_name=user.display_name, avatar_url=user.avatar_url),
        tokens=tokens,
    )


@router.get("/github/authorize")
async def github_authorize():
    state = secrets.token_urlsafe(16)
    gh = GitHubService()
    url = await gh.get_oauth_url(state)
    return {"url": url, "state": state}


@router.get("/github/callback", response_model=AuthResponse)
async def github_callback(code: str, db: DBDep):
    user, tokens, is_new = await exchange_github_code(db, code)
    return AuthResponse(
        user=UserOut(id=user.id, email=user.email, display_name=user.display_name, avatar_url=user.avatar_url),
        tokens=tokens,
        is_new=is_new,
    )


@router.post("/refresh", response_model=TokenPair)
async def refresh_tokens(body: RefreshRequest):
    from jose import JWTError
    try:
        user_id = decode_refresh_token(body.refresh_token)
    except JWTError:
        raise UnauthorizedError("Invalid or expired refresh token.")
    return issue_token_pair(user_id)


@router.post("/logout", status_code=204)
async def logout(current_user: CurrentUser, response: Response):
    # Stateless JWT: client discards tokens. Future: add token blocklist.
    return Response(status_code=204)
