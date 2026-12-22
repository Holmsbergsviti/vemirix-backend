"""
Authentication endpoints.

Purpose:
- GitHub OAuth login/callback + email/password flows.
- Token issuance, refresh, and logout.
"""
from __future__ import annotations

from fastapi import APIRouter, Response
from jwt import PyJWTError as JWTError
from pydantic import BaseModel, EmailStr, Field

from app.api.deps import CurrentSession, CurrentUser, DBDep
from app.core.errors import UnauthorizedError
from app.core.security import (
    TokenPair,
    create_oauth_state,
    decode_claims,
    issue_token_pair,
    verify_oauth_state,
)
from app.services import activity_service, session_service
from app.services.auth_service import (
    exchange_github_code,
    get_active_user,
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
    await activity_service.record_for_all_workspaces(db, user, "auth.signed_up")
    return AuthResponse(
        user=UserOut(id=user.id, email=user.email, display_name=user.display_name, avatar_url=user.avatar_url),
        tokens=tokens,
        is_new=True,
    )


@router.post("/login", response_model=AuthResponse)
async def login(body: LoginRequest, db: DBDep):
    user, tokens = await login_with_password(db, body.email, body.password)
    await activity_service.record_for_all_workspaces(
        db, user, "auth.signed_in", {"method": "password"},
    )
    return AuthResponse(
        user=UserOut(id=user.id, email=user.email, display_name=user.display_name, avatar_url=user.avatar_url),
        tokens=tokens,
    )


@router.get("/github/authorize")
async def github_authorize():
    """
    Begin the GitHub handshake.

    Returns the consent URL as JSON rather than redirecting: the caller is a
    fetch from the browser app, not a navigation, so a 302 here would be
    followed by fetch and the user would never see GitHub's consent screen.
    The client navigates to `url` itself.
    """
    state = create_oauth_state()
    gh = GitHubService()
    url = await gh.get_oauth_url(state)
    return {"url": url, "state": state}


@router.get("/github/callback", response_model=AuthResponse)
async def github_callback(code: str, state: str, db: DBDep):
    """
    Complete the handshake.

    `state` is required and verified. An unverified state is a login-CSRF hole:
    it lets an attacker bind a victim's session to the attacker's GitHub
    account.
    """
    try:
        state_claims = verify_oauth_state(state)
    except JWTError:
        raise UnauthorizedError(
            "Invalid or expired sign-in request. Please start again."
        ) from None
    # Signed and fresh is not enough: a state is good for one sign-in.
    await session_service.consume_oauth_state(db, state_claims)

    user, tokens, is_new = await exchange_github_code(db, code)
    await activity_service.record_for_all_workspaces(
        db, user, "auth.signed_up" if is_new else "auth.signed_in", {"method": "github"},
    )
    return AuthResponse(
        user=UserOut(id=user.id, email=user.email, display_name=user.display_name, avatar_url=user.avatar_url),
        tokens=tokens,
        is_new=is_new,
    )


@router.post("/refresh", response_model=TokenPair)
async def refresh_tokens(body: RefreshRequest, db: DBDep):
    try:
        claims = decode_claims(body.refresh_token, "refresh")
    except JWTError:
        raise UnauthorizedError("Invalid or expired refresh token.")
    # A deactivated, deleted or signed-out account must not mint itself new tokens.
    user = await get_active_user(db, claims["sub"])
    await session_service.ensure_session_valid(db, user, claims)
    # Same session id: signing out later revokes the refreshed tokens too.
    return issue_token_pair(user.id, claims.get("sid"))


@router.post("/logout", status_code=204)
async def logout(session: CurrentSession, db: DBDep):
    """Sign out this session: its access and refresh tokens stop working now."""
    user, claims = session
    await session_service.revoke_session(db, user.id, claims.get("sid"))
    return Response(status_code=204)


@router.post("/logout-all", status_code=204)
async def logout_everywhere(current_user: CurrentUser, db: DBDep):
    """Sign out every session of this account, on every device, this one included."""
    await session_service.revoke_all_sessions(db, current_user)
    await activity_service.record_for_all_workspaces(db, current_user, "auth.signed_out_everywhere")
    return Response(status_code=204)
