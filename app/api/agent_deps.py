"""
FastAPI dependencies for API-key (agent) authentication.

Purpose:
- Resolve `Authorization: Bearer vmx_...` (or `X-API-Key: vmx_...`) into an
  AgentPrincipal for the /api/v1/agent endpoints and the MCP server.

Kept apart from app/api/deps.py on purpose: API keys are accepted ONLY on the
agent surface. Every other endpoint still takes a person's session token, so a
leaked key cannot manage members, attach repositories or mint more keys.
"""
from __future__ import annotations

from typing import Annotated

from fastapi import Depends, Header
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.api.deps import DBDep
from app.core.errors import UnauthorizedError
from app.services.api_key_service import AgentPrincipal, authenticate, charge

_bearer = HTTPBearer(auto_error=False, description="A Vemirix API key: vmx_...")


def presented_key(
    credentials: HTTPAuthorizationCredentials | None,
    x_api_key: str | None,
) -> str | None:
    if credentials and credentials.credentials:
        return credentials.credentials.strip()
    if x_api_key:
        return x_api_key.strip()
    return None


async def get_agent_principal(
    db: DBDep,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    x_api_key: Annotated[str | None, Header()] = None,
) -> AgentPrincipal:
    raw = presented_key(credentials, x_api_key)
    if not raw:
        raise UnauthorizedError(
            "API key required. Send it as 'Authorization: Bearer vmx_...'. "
            "Create one in Vemirix, under Agents."
        )
    principal = await authenticate(db, raw)
    charge(principal)
    return principal


AgentDep = Annotated[AgentPrincipal, Depends(get_agent_principal)]
