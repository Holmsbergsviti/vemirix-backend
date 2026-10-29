"""
API key management endpoints.

Purpose:
- Create, list and revoke the workspace API keys that agents and scripts use.

These take a person's session, never an API key: a key cannot mint or revoke
keys. See app/services/api_key_service.py for who may see and revoke what.
"""
from __future__ import annotations

from fastapi import APIRouter
from pydantic import BaseModel, Field

from app.api.deps import CurrentUser, DBDep
from app.models.api_key import ApiKeyScope
from app.services import api_key_service

router = APIRouter(prefix="/workspaces/{workspace_id}/api-keys", tags=["api-keys"])


class CreateApiKeyRequest(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    scopes: list[str] = Field(default_factory=lambda: list(ApiKeyScope.ALL))
    # null: never expires.
    expires_in_days: int | None = 90


class ApiKeyOut(BaseModel):
    id: str
    name: str
    prefix: str
    scopes: list[str]
    user_id: str
    created_at: str
    expires_at: str | None
    last_used_at: str | None
    # True for a connection an MCP client made through OAuth (a connector),
    # rather than a key someone created and pasted.
    oauth_client: bool = False


class CreatedApiKeyOut(ApiKeyOut):
    # The full key. Returned once, here, and never again.
    key: str


def _out(k) -> ApiKeyOut:
    return ApiKeyOut(
        id=k.id, name=k.name, prefix=k.prefix, scopes=sorted(k.scope_set), user_id=k.user_id,
        created_at=k.created_at.isoformat() if k.created_at else "",
        expires_at=k.expires_at.isoformat() if k.expires_at else None,
        last_used_at=k.last_used_at.isoformat() if k.last_used_at else None,
        oauth_client=k.oauth_client_id is not None,
    )


@router.get("", response_model=list[ApiKeyOut])
async def list_api_keys(workspace_id: str, current_user: CurrentUser, db: DBDep):
    """Your keys in this workspace. Owners and admins see everyone's."""
    return [_out(k) for k in await api_key_service.list_keys(db, workspace_id, current_user.id)]


@router.post("", response_model=CreatedApiKeyOut, status_code=201)
async def create_api_key(
    workspace_id: str, body: CreateApiKeyRequest, current_user: CurrentUser, db: DBDep
):
    """Create a key that acts as you, in this workspace only. The key is shown once."""
    key, raw = await api_key_service.create_key(
        db, workspace_id, current_user.id, body.name, body.scopes, body.expires_in_days
    )
    return CreatedApiKeyOut(**_out(key).model_dump(), key=raw)


@router.delete("/{key_id}", status_code=204)
async def revoke_api_key(workspace_id: str, key_id: str, current_user: CurrentUser, db: DBDep):
    await api_key_service.revoke_key(db, workspace_id, key_id, current_user.id)
