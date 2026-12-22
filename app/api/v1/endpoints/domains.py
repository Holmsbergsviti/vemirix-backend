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
from app.models.verified_domain import VERIFICATION_TTL, VerificationMethod, VerifiedDomain
from app.services import activity_service
from app.services.web.ownership import (
    challenge_instructions,
    delete_domain,
    domain_status,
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
    # pending | verified | expired | failed. See ownership.domain_status.
    status: str
    # Kept for older clients: status == "verified".
    verified: bool
    method: str | None
    # A DNS proof covers every subdomain too.
    covers_subdomains: bool
    verified_at: str | None
    expires_at: str | None
    last_checked_at: str | None
    last_error: str | None
    expires_in_days: int
    instructions: dict[str, str]


def _out(record: VerifiedDomain) -> DomainOut:
    state = domain_status(record)
    return DomainOut(
        id=record.id,
        hostname=record.hostname,
        status=state,
        verified=state == "verified",
        method=record.method,
        covers_subdomains=state == "verified" and record.method == VerificationMethod.DNS_TXT,
        verified_at=record.verified_at.isoformat() if record.verified_at else None,
        expires_at=(
            (record.verified_at + VERIFICATION_TTL).isoformat() if record.verified_at else None
        ),
        last_checked_at=record.last_checked_at.isoformat() if record.last_checked_at else None,
        last_error=record.last_error,
        expires_in_days=VERIFICATION_TTL.days,
        instructions=challenge_instructions(record),
    )


def _log(db, record: VerifiedDomain, action: str, user, details: dict | None = None) -> None:
    activity_service.record(
        db, record.workspace_id, action, user=user, target_type="domain",
        target_id=record.id, target_name=record.hostname, details=details,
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
    known = {d.id for d in await list_domains(db, workspace_id, current_user.id)}
    record = await get_or_create_challenge(db, workspace_id, body.hostname, current_user.id)
    if record.id not in known:
        _log(db, record, "domain.added", current_user)
    return _out(record)


@router.post("/{domain_id}/verify", response_model=DomainOut)
async def check_domain(
    workspace_id: str, domain_id: str, current_user: CurrentUser, db: DBDep
):
    """Check the challenge now. Safe to call repeatedly while DNS propagates."""
    record = await get_domain(db, domain_id, workspace_id, current_user.id)
    was = domain_status(record)
    record = await verify_domain(db, record)
    if domain_status(record) == "verified" and was != "verified":
        _log(db, record, "domain.verified", current_user, {"method": record.method})
    return _out(record)


@router.delete("/{domain_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_domain(
    workspace_id: str, domain_id: str, current_user: CurrentUser, db: DBDep
):
    """Forget a hostname. Repositories deployed there stop getting web checks."""
    record = await get_domain(db, domain_id, workspace_id, current_user.id)
    _log(db, record, "domain.removed", current_user)
    await delete_domain(db, record)
