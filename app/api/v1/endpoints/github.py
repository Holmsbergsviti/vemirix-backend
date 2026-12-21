"""
GitHub integration endpoints.

Purpose:
- List accessible repos from GitHub.
- Connect/disconnect GitHub for a workspace.
"""
from __future__ import annotations

import json

from fastapi import APIRouter, Request
from pydantic import BaseModel
from sqlalchemy import select

from app.api.deps import CurrentUser, DBDep
from app.core.config import settings
from app.core.errors import GitHubAuthError, NotFoundError, UnauthorizedError, ValidationError
from app.core.logging import get_logger
from app.models.user import GitHubIdentity
from app.services.fix_service import fix_unavailable_reason
from app.services.github_service import GitHubService
from app.services.github_tokens import usable_token

router = APIRouter(prefix="/github", tags=["github"])
logger = get_logger(__name__)


class GithubRepoOut(BaseModel):
    id: int
    name: str
    full_name: str
    private: bool
    default_branch: str
    description: str | None
    clone_url: str
    updated_at: str | None


@router.get("/repos", response_model=list[GithubRepoOut])
async def list_github_repos(
    current_user: CurrentUser,
    db: DBDep,
    page: int = 1,
    per_page: int = 50,
):
    """List GitHub repos accessible to the authenticated user."""
    identity = await db.scalar(
        select(GitHubIdentity).where(GitHubIdentity.user_id == current_user.id)
    )
    if not identity:
        raise GitHubAuthError("No GitHub account is connected. Sign in with GitHub to connect one.")

    token = await usable_token(db, identity)
    async with GitHubService() as gh:
        repos = await gh.list_repos(token, page=page, per_page=per_page)
    return [
        GithubRepoOut(
            id=r["id"],
            name=r["name"],
            full_name=r["full_name"],
            private=r["private"],
            default_branch=r.get("default_branch", "main"),
            description=r.get("description"),
            clone_url=r["clone_url"],
            updated_at=r.get("updated_at"),
        )
        for r in repos
    ]


class GitHubAppOut(BaseModel):
    """Whether automatic pull request checks are available, and where to install the App."""

    enabled: bool
    install_url: str | None
    # Whether "Fix with AI" can run here, and why not when it cannot.
    fix_enabled: bool = False
    fix_unavailable_reason: str | None = None


@router.get("/app", response_model=GitHubAppOut)
async def github_app_info(current_user: CurrentUser):
    reason = fix_unavailable_reason()
    return GitHubAppOut(
        fix_enabled=reason is None,
        fix_unavailable_reason=reason,
        enabled=settings.github_app_enabled,
        install_url=settings.github_app_install_url if settings.github_app_enabled else None,
    )


@router.post("/webhook", status_code=202)
async def github_webhook(request: Request, db: DBDep):
    """
    GitHub App webhook deliveries. No user session: the delivery is
    authenticated by its `X-Hub-Signature-256` HMAC alone, checked over the
    raw body before anything in it is read.
    """
    if not settings.github_app_enabled:
        raise NotFoundError("Not found.")
    from app.services.github_app import verify_signature
    from app.services.pr_check_service import handle_event

    body = await request.body()
    if not verify_signature(body, request.headers.get("X-Hub-Signature-256")):
        raise UnauthorizedError("Bad webhook signature.")
    event = request.headers.get("X-GitHub-Event", "")
    if event == "ping":
        return {"result": "pong"}
    try:
        payload = json.loads(body)
    except ValueError:
        raise ValidationError("Webhook body is not JSON.") from None
    if not isinstance(payload, dict):
        raise ValidationError("Webhook body is not an object.")
    result = await handle_event(db, event, payload)
    logger.info(
        "GitHub webhook", gh_event=event, action=payload.get("action"),
        delivery=request.headers.get("X-GitHub-Delivery"), result=result,
    )
    return {"result": result}
