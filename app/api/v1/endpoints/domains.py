"""
Domain ownership endpoints.

Purpose:
- Issue and check proof that a workspace controls a hostname.
- Nothing may be scanned over the network without a current pass here.

The token is returned to the workspace that requested it and to nobody else:
anyone who can read a challenge token can publish it, and publishing it is the
whole proof.
"""
from __future__ import annotations

from fastapi import APIRouter, status
from pydantic import BaseModel

from app.api.deps import CurrentUser, DBDep
from app.models.verified_domain import VERIFICATION_TTL, VerifiedDomain
from app.services.web.ownership import (
    challenge_instructions,
    get_domain,
    get_or_create_challenge,
    list_domains,
)
from app.services.web.ownership import verify as verify_domain

router = APIRouter(prefix="/workspaces/{workspace_id}/domains", tags=["domains"])


class AddDomainRequest(BaseModel):
    hostname: str


class DomainOut(BaseModel):
    id: str
    hostname: str
    verified: bool
    method: str | None
    verified_at: str | None
    last_checked_at: str | None
    last_error: str | None
    expires_in_days: int
    instructions: dict[str, str]


def _out(record: VerifiedDomain) -> DomainOut:
    return DomainOut(
        id=record.id,
        hostname=record.hostname,
        verified=record.is_current,
        method=record.method,
        verified_at=record.verified_at.isoformat() if record.verified_at else None,
        last_checked_at=record.last_checked_at.isoformat() if record.last_checked_at else None,
        last_error=record.last_error,
        expires_in_days=VERIFICATION_TTL.days,
        instructions=challenge_instructions(record),
    )


@router.get("", response_model=list[DomainOut])
async def list_workspace_domains(workspace_id: str, current_user: CurrentUser, db: DBDep):
    return [_out(d) for d in await list_domains(db, workspace_id, current_user.id)]


@router.post("", response_model=DomainOut, status_code=status.HTTP_201_CREATED)
async def add_domain(
    workspace_id: str, body: AddDomainRequest, current_user: CurrentUser, db: DBDep
):
    """
    Start verification for a hostname.

    Idempotent: asking twice returns the same challenge, so a token that has
    already been published stays valid.
    """
    record = await get_or_create_challenge(db, workspace_id, body.hostname, current_user.id)
    return _out(record)


@router.post("/{domain_id}/verify", response_model=DomainOut)
async def check_domain(
    workspace_id: str, domain_id: str, current_user: CurrentUser, db: DBDep
):
    """Check the challenge now. Safe to call repeatedly while DNS propagates."""
    record = await get_domain(db, domain_id, workspace_id, current_user.id)
    return _out(await verify_domain(db, record))
