"""
Proving that a customer controls the host they want scanned.

Purpose:
- Issue a challenge, check it, and refuse network scanning without a current pass.

## Why the bar is here and not lower

A code scan needs a repository the customer can already grant access to; GitHub
does the authorising. A network scan has no such gatekeeper -- anyone can type
any hostname. Probing a host you do not own is a criminal offence in most
jurisdictions regardless of intent, and *"the customer asked us to"* is not a
defence if the customer was lying.

So this is the gate, and it fails closed. Two standard methods, the same ones
Let's Encrypt and Google Search Console use:

**DNS TXT** -- publish the token at `_vemirix-challenge.<hostname>`. Proves
control of the domain's DNS, which is the stronger claim.

**HTTP file** -- serve the token at
`https://<hostname>/.well-known/vemirix-challenge.txt`. Proves control of what
answers on that host, which is precisely the thing being scanned.

Either is sufficient. Both are re-checked before every scan rather than trusted
once, because domains change hands and a proof from last year says nothing
about today.
"""
from __future__ import annotations

import secrets
from datetime import UTC, datetime

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import NotFoundError, ValidationError
from app.core.logging import get_logger
from app.db.base import new_uuid
from app.models.verified_domain import VERIFICATION_TTL, VerificationMethod, VerifiedDomain
from app.services.repo_service import _assert_workspace_access
from app.services.web import safe_http
from app.services.web.safe_http import UnsafeTargetError

logger = get_logger(__name__)

DNS_LABEL = "_vemirix-challenge"
HTTP_PATH = "/.well-known/vemirix-challenge.txt"


class DomainNotVerifiedError(ValidationError):
    """A scan was requested against a host nobody has proved they own."""


def _normalise(hostname: str) -> str:
    """Reduce user input to a bare hostname, and reject what cannot be one."""
    host = hostname.strip().lower()
    for prefix in ("https://", "http://"):
        if host.startswith(prefix):
            host = host[len(prefix):]
    host = host.split("/", 1)[0].split("@")[-1].split(":")[0].rstrip(".")

    if not host or "." not in host or " " in host:
        raise ValidationError(f"{hostname!r} is not a hostname.")
    # A literal address cannot be verified -- there is no DNS to publish under
    # and no ownership record to point at.
    if host.replace(".", "").isdigit() or host.startswith("["):
        raise ValidationError("Verify a hostname, not an IP address.")
    if host in ("localhost",) or host.endswith((".localhost", ".local", ".internal")):
        raise ValidationError(f"{host} is not a public hostname.")
    return host


async def get_or_create_challenge(
    db: AsyncSession, workspace_id: str, hostname: str, user_id: str
) -> VerifiedDomain:
    """Return the pending or existing record for a hostname, creating one if needed."""
    await _assert_workspace_access(db, workspace_id, user_id)
    host = _normalise(hostname)
    existing = await db.scalar(
        select(VerifiedDomain).where(
            VerifiedDomain.workspace_id == workspace_id,
            VerifiedDomain.hostname == host,
        )
    )
    if existing:
        return existing

    record = VerifiedDomain(
        id=new_uuid(),
        workspace_id=workspace_id,
        hostname=host,
        token=f"vemirix-verification={secrets.token_urlsafe(24)}",
    )
    db.add(record)
    await db.commit()
    await db.refresh(record)
    logger.info("Domain challenge issued", hostname=host, workspace_id=workspace_id)
    return record


def challenge_instructions(record: VerifiedDomain) -> dict[str, str]:
    """What the customer has to do, in the form they will copy and paste."""
    return {
        "dns_record_name": f"{DNS_LABEL}.{record.hostname}",
        "dns_record_type": "TXT",
        "dns_record_value": record.token,
        "http_url": f"https://{record.hostname}{HTTP_PATH}",
        "http_file_contents": record.token,
    }


async def _check_dns(hostname: str, token: str) -> bool:
    import asyncio

    import dns.asyncresolver
    import dns.exception

    name = f"{DNS_LABEL}.{hostname}"
    try:
        answers = await asyncio.wait_for(
            dns.asyncresolver.resolve(name, "TXT"), timeout=8.0
        )
    except (dns.exception.DNSException, TimeoutError, OSError):
        return False
    for record in answers:
        joined = "".join(part.decode() for part in record.strings)
        if secrets.compare_digest(joined.strip(), token):
            return True
    return False


async def _check_http(hostname: str, token: str) -> bool:
    try:
        response = await safe_http.fetch(f"https://{hostname}{HTTP_PATH}")
    except (UnsafeTargetError, httpx.HTTPError, OSError):
        # A host that is unreachable, refuses TLS or points somewhere unsafe is
        # simply unverified. Anything else is a bug and should not be hidden.
        return False
    if response.status_code != 200:
        return False
    # A single-page app answers 200 with its index for every path, so the body
    # has to match exactly rather than merely contain the token.
    return secrets.compare_digest(response.body.strip(), token)


async def verify(db: AsyncSession, record: VerifiedDomain) -> VerifiedDomain:
    """Attempt both methods. DNS first: it is the stronger claim."""
    record.last_checked_at = datetime.now(UTC)

    if await _check_dns(record.hostname, record.token):
        record.method = VerificationMethod.DNS_TXT
        record.verified_at = datetime.now(UTC)
        record.last_error = None
    elif await _check_http(record.hostname, record.token):
        record.method = VerificationMethod.HTTP_FILE
        record.verified_at = datetime.now(UTC)
        record.last_error = None
    else:
        record.last_error = (
            f"Neither check passed. Publish a TXT record at {DNS_LABEL}.{record.hostname} "
            f"with the token, or serve it at https://{record.hostname}{HTTP_PATH}. "
            "DNS changes can take a few minutes to propagate."
        )

    await db.commit()
    await db.refresh(record)
    logger.info(
        "Domain verification attempted",
        hostname=record.hostname,
        verified=bool(record.verified_at),
        method=record.method,
    )
    return record


async def require_verified(db: AsyncSession, workspace_id: str, hostname: str) -> VerifiedDomain:
    """
    The gate. Returns the record, or refuses the scan.

    Re-checks rather than trusting the stored flag when the proof has aged out:
    a verification is evidence about the moment it was taken.
    """
    host = _normalise(hostname)
    record = await db.scalar(
        select(VerifiedDomain).where(
            VerifiedDomain.workspace_id == workspace_id,
            VerifiedDomain.hostname == host,
        )
    )
    if not record:
        raise DomainNotVerifiedError(
            f"{host} has not been verified. Prove you control it before Vemirix will "
            "send it any traffic."
        )
    if not record.is_current:
        record = await verify(db, record)
    if not record.is_current:
        raise DomainNotVerifiedError(
            f"Ownership of {host} could not be confirmed. "
            f"Verification expires after {VERIFICATION_TTL.days} days and must be renewed. "
            f"{record.last_error or ''}".strip()
        )
    return record


async def list_domains(
    db: AsyncSession, workspace_id: str, user_id: str
) -> list[VerifiedDomain]:
    await _assert_workspace_access(db, workspace_id, user_id)
    result = await db.execute(
        select(VerifiedDomain)
        .where(VerifiedDomain.workspace_id == workspace_id)
        .order_by(VerifiedDomain.hostname)
    )
    return list(result.scalars())


async def get_domain(
    db: AsyncSession, domain_id: str, workspace_id: str, user_id: str
) -> VerifiedDomain:
    await _assert_workspace_access(db, workspace_id, user_id)
    record = await db.scalar(
        select(VerifiedDomain).where(
            VerifiedDomain.id == domain_id,
            VerifiedDomain.workspace_id == workspace_id,
        )
    )
    if not record:
        raise NotFoundError("Domain not found.")
    return record


async def set_deployed_url(
    db: AsyncSession, repo, url: str | None, user_id: str
):
    """
    Point a repository at the site it runs on.

    Refuses unless the hostname is verified for that repository's workspace.
    Doing the check here rather than at scan time means a customer finds out
    they need to verify when they configure it, not when a scan silently skips
    half its work.
    """
    if not url:
        repo.deployed_url = None
        await db.commit()
        return repo

    host = _normalise(url)
    await require_verified(db, repo.workspace_id, host)
    repo.deployed_url = f"https://{host}"
    await db.commit()
    await db.refresh(repo)
    logger.info("Deployment URL set", repo=repo.full_name, hostname=host)
    return repo
