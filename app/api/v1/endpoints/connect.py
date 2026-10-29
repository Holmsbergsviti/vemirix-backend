"""
Consent for MCP clients: the endpoints behind the app's /app/connect page.

Purpose:
- Show the signed-in person which app is asking, for what, and where it will
  send them back; record their answer.

These take a person's session. The OAuth endpoints the client itself calls
are in app/mcp/oauth.py.
"""
from __future__ import annotations

from fastapi import APIRouter
from pydantic import BaseModel, Field

from app.api.deps import CurrentUser, DBDep
from app.services import mcp_oauth_service

router = APIRouter(prefix="/connect", tags=["connect"])


class ConnectPreviewRequest(BaseModel):
    request: str = Field(min_length=1, max_length=8000)


class ConnectPreviewOut(BaseModel):
    client_id: str
    client_name: str
    client_uri: str | None
    redirect_uri: str
    # Shown to the person: where the browser goes after they decide.
    redirect_host: str
    scopes: list[str]


class ConnectDecisionRequest(BaseModel):
    request: str = Field(min_length=1, max_length=8000)
    approve: bool
    workspace_id: str | None = None
    # Defaults to what the app asked for; may only narrow it.
    scopes: list[str] | None = None


class ConnectDecisionOut(BaseModel):
    redirect_to: str


@router.post("/preview", response_model=ConnectPreviewOut)
async def preview(body: ConnectPreviewRequest, current_user: CurrentUser, db: DBDep):
    p = await mcp_oauth_service.preview(db, body.request)
    return ConnectPreviewOut(**p.__dict__)


@router.post("/decision", response_model=ConnectDecisionOut)
async def decide(body: ConnectDecisionRequest, current_user: CurrentUser, db: DBDep):
    url = await mcp_oauth_service.decide(
        db, body.request, current_user.id, body.approve, body.workspace_id, body.scopes,
    )
    return ConnectDecisionOut(redirect_to=url)
