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

So this is the gate, and it fails closed. Three standard methods, the same ones
Google Search Console uses:

**DNS TXT** -- publish the token at `_vemirix-challenge.<hostname>`. Proves
control of the domain's DNS, which is the stronger claim, so a DNS-verified
domain also covers its subdomains.

**HTML meta tag** -- put `<meta name="vemirix-site-verification" content=...>`
in the `<head>` of the site's home page. Proves control of what answers on that
host, which is precisely the thing being scanned.

**HTTP file** -- serve the token at
`https://<hostname>/.well-known/vemirix-challenge.txt`. Same claim as the tag.

## Why the result is the same every time you ask

A check answers from the source, not from a cache. DNS is asked of the
domain's own nameservers first, so a "not found" cached by a resolver before
the record was published cannot hide it for hours; public resolvers are the
fallback. A check that could not be completed (a timeout, a site that is
down) is never treated as proof that the token is gone: it is recorded and
leaves an existing verification in place. Only a clear answer that the token
is not there takes a verification away.

A pass stands for 30 days and is then re-checked before the next scan,
because domains change hands and a proof from last year says nothing about
today.
"""
from __future__ import annotations

import re
import secrets
from dataclasses import dataclass, field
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
META_NAME = "vemirix-site-verification"
TOKEN_PREFIX = "vemirix-verification="
PUBLIC_RESOLVERS = ("1.1.1.1", "8.8.8.8", "9.9.9.9")
DNS_TIMEOUT = 4.0


class DomainNotVerifiedError(ValidationError):
    """A scan was requested against a host nobody has proved they own."""


@dataclass
class CheckResult:
    """
    The outcome of one method.

    `definitive` separates "asked, and the token is not there" from "could not
    ask". Only the first may take away an existing verification.
    """

    ok: bool
    definitive: bool = True
    detail: str = ""
    method: str | None = None
    seen: list[str] = field(default_factory=list)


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


def _secret(token: str) -> str:
    """The random part of a token, without the `vemirix-verification=` prefix."""
    return token[len(TOKEN_PREFIX):] if token.startswith(TOKEN_PREFIX) else token


def _matches(value: str, token: str) -> bool:
    """
    True if a published value is this token.

    Forgiving about what people paste and what DNS consoles do to it: quotes,
    surrounding whitespace, and the prefix may be present or not. Strict about
    the secret itself, which must match exactly.
    """
    cleaned = value.strip().strip('"').strip("'").strip()
    return secrets.compare_digest(_secret(cleaned).encode(), _secret(token).encode())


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
        "meta_tag": f'<meta name="{META_NAME}" content="{_secret(record.token)}">',
        "meta_url": f"https://{record.hostname}/",
        "http_url": f"https://{record.hostname}{HTTP_PATH}",
        "http_file_contents": record.token,
    }


async def _txt_from_authority(name: str) -> CheckResult | None:
    """
    Ask the domain's own nameservers. None when they cannot be asked.

    This is what makes a check repeatable: a resolver that looked up the name
    before the record existed caches "no such name" for as long as the zone's
    negative TTL, which can be hours. The authority has no such memory.
    """
    import asyncio

    import dns.asyncquery
    import dns.asyncresolver
    import dns.exception
    import dns.message
    import dns.rcode
    import dns.rdatatype

    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.nameservers = list(PUBLIC_RESOLVERS)
    resolver.lifetime = DNS_TIMEOUT * 2
    try:
        zone = await dns.asyncresolver.zone_for_name(name, resolver=resolver)
        ns_answer = await resolver.resolve(zone, "NS")
        addresses: list[str] = []
        for ns in list(ns_answer)[:3]:
            try:
                a = await resolver.resolve(ns.target, "A")
                addresses.extend(r.address for r in a)
            except dns.exception.DNSException:
                continue
    except (dns.exception.DNSException, TimeoutError, OSError):
        return None

    for address in addresses[:3]:
        query = dns.message.make_query(name, "TXT")
        try:
            response, _ = await asyncio.wait_for(
                dns.asyncquery.udp_with_fallback(query, address, timeout=DNS_TIMEOUT),
                timeout=DNS_TIMEOUT * 2,
            )
        except (dns.exception.DNSException, TimeoutError, OSError):
            continue
        rcode = response.rcode()
        if rcode == dns.rcode.NXDOMAIN:
            return CheckResult(ok=False, definitive=True)
        if rcode != dns.rcode.NOERROR:
            continue
        values = [
            "".join(part.decode(errors="replace") for part in rdata.strings)
            for rrset in response.answer if rrset.rdtype == dns.rdatatype.TXT
            for rdata in rrset
        ]
        if not values and any(r.rdtype == dns.rdatatype.CNAME for r in response.answer):
            # The name is an alias into another zone; this server cannot say.
            return None
        return CheckResult(ok=False, definitive=True, seen=values)
    return None


async def _txt_from_resolvers(name: str) -> CheckResult | None:
    """
    The same question asked of public resolvers, then of the system's own.
    None when none answer.

    The system resolver is last because it is the one most likely to hold a
    stale "no such name", but some networks only allow DNS through it.
    """
    import dns.asyncresolver
    import dns.exception
    import dns.resolver

    public = dns.asyncresolver.Resolver(configure=False)
    public.nameservers = list(PUBLIC_RESOLVERS)
    resolvers = [public]
    try:
        resolvers.append(dns.asyncresolver.Resolver())
    except (dns.exception.DNSException, OSError):
        pass

    answered: CheckResult | None = None
    for resolver in resolvers:
        resolver.lifetime = DNS_TIMEOUT * 2
        try:
            answer = await resolver.resolve(name, "TXT")
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            answered = answered or CheckResult(ok=False, definitive=True)
            continue
        except (dns.exception.DNSException, TimeoutError, OSError):
            continue
        values = [
            "".join(part.decode(errors="replace") for part in rdata.strings) for rdata in answer
        ]
        answered = CheckResult(ok=False, definitive=True, seen=values)
        break
    return answered


async def _check_dns(hostname: str, token: str) -> CheckResult:
    name = f"{DNS_LABEL}.{hostname}"
    authority = await _txt_from_authority(name)
    if authority and any(_matches(v, token) for v in authority.seen):
        return CheckResult(ok=True, method=VerificationMethod.DNS_TXT,
                           detail=f"Found the TXT record at {name}.")
    # The authority is the truth about what is published now. Public resolvers
    # are asked as well, in case the authority could not be reached or the
    # name is an alias it cannot answer for.
    public = await _txt_from_resolvers(name)
    if public and any(_matches(v, token) for v in public.seen):
        return CheckResult(ok=True, method=VerificationMethod.DNS_TXT,
                           detail=f"Found the TXT record at {name}.")

    answered = authority or public
    if answered is None:
        return CheckResult(ok=False, definitive=False,
                           detail=f"Could not look up {name}: DNS did not answer.")
    if answered.seen:
        shown = ", ".join(f'"{v[:60]}"' for v in answered.seen[:3])
        return CheckResult(ok=False, definitive=True, seen=answered.seen,
                           detail=f"{name} has TXT records, but none is this domain's token: {shown}.")
    return CheckResult(ok=False, definitive=True, detail=f"No TXT record at {name} yet.")


def _same_site(start_host: str, final_url: str) -> bool:
    """
    Redirects may move between a host and its `www.` twin, nowhere else.

    Anything wider would let a redirect on someone else's site vouch for a
    host it does not serve.
    """
    final = httpx.URL(final_url).host.lower()
    return final in (start_host, f"www.{start_host}") or start_host == f"www.{final}"


_HEAD_END = re.compile(r"</head\s*>", re.IGNORECASE)
_META = re.compile(r"<meta\b[^>]*>", re.IGNORECASE)
_ATTR = re.compile(r"""([a-zA-Z-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))""")


def _meta_content(html: str) -> list[str]:
    """Values of `<meta name="vemirix-site-verification">` tags in the document head."""
    head = _HEAD_END.split(html, maxsplit=1)[0]
    values = []
    for tag in _META.findall(head):
        attrs = {m.group(1).lower(): next(g for g in m.groups()[1:] if g is not None)
                 for m in _ATTR.finditer(tag)}
        if attrs.get("name", "").lower() == META_NAME and "content" in attrs:
            values.append(attrs["content"])
    return values


async def _fetch(url: str, hostname: str) -> tuple[safe_http.Response | None, str]:
    try:
        response = await safe_http.fetch(url)
    except (UnsafeTargetError, httpx.HTTPError, OSError) as exc:
        return None, f"Could not fetch {url}: {exc or type(exc).__name__}."
    if not _same_site(hostname, response.url):
        return None, f"{url} redirected to {response.url}, which is a different host."
    return response, ""


async def _check_http(hostname: str, token: str) -> CheckResult:
    """The file first, then the meta tag on the home page."""
    reasons: list[str] = []
    definitive = True

    file_url = f"https://{hostname}{HTTP_PATH}"
    response, error = await _fetch(file_url, hostname)
    if response is None:
        reasons.append(error)
        definitive = False
    elif response.status_code == 200 and _matches(response.body, token):
        # A single-page app answers 200 with its index for every path, so the
        # body has to be the token alone rather than merely contain it.
        return CheckResult(ok=True, method=VerificationMethod.HTTP_FILE,
                           detail=f"Found the token at {file_url}.")
    elif response.status_code >= 500:
        reasons.append(f"{file_url} answered {response.status_code}.")
        definitive = False

    home_url = f"https://{hostname}/"
    response, error = await _fetch(home_url, hostname)
    if response is None:
        reasons.append(error)
        definitive = False
    elif response.status_code >= 500:
        reasons.append(f"{home_url} answered {response.status_code}.")
        definitive = False
    elif any(_matches(v, token) for v in _meta_content(response.body)):
        return CheckResult(ok=True, method=VerificationMethod.HTML_META,
                           detail=f"Found the meta tag on {home_url}.")
    else:
        reasons.append(f"No verification file or meta tag on {hostname}.")

    return CheckResult(ok=False, definitive=definitive, detail=" ".join(reasons))


def domain_status(record: VerifiedDomain) -> str:
    """
    One word for the UI, derived from the record so it cannot disagree with it.

    verified: passed within the last 30 days. expired: passed once, older than
    that; re-checked automatically before the next scan. failed: checked, never
    passed (or a later check showed the token gone). pending: never checked.
    """
    if record.verified_at:
        return "verified" if record.is_current else "expired"
    return "failed" if record.last_checked_at else "pending"


async def verify(db: AsyncSession, record: VerifiedDomain) -> VerifiedDomain:
    """Try DNS, then the site itself. Any one passing is enough."""
    now = datetime.now(UTC)
    record.last_checked_at = now

    dns_result = await _check_dns(record.hostname, record.token)
    result = dns_result if dns_result.ok else await _check_http(record.hostname, record.token)

    if result.ok:
        record.method = result.method
        record.verified_at = now
        record.last_error = None
    else:
        problems = f"DNS: {dns_result.detail} Website: {result.detail}"
        if dns_result.definitive and result.definitive:
            # A clear answer that the token is not published anywhere. Whatever
            # was proved before no longer holds.
            record.verified_at = None
            record.method = None
            record.last_error = problems
        else:
            # Something could not be asked. That is not evidence the token is
            # gone, so an existing pass stands until it expires.
            record.last_error = f"The check could not be completed. {problems}"

    await db.commit()
    await db.refresh(record)
    logger.info(
        "Domain verification attempted",
        hostname=record.hostname,
        status=domain_status(record),
        method=record.method,
    )
    return record


def _parents(host: str) -> list[str]:
    """`a.b.example.com` -> [`b.example.com`, `example.com`]."""
    labels = host.split(".")
    return [".".join(labels[i:]) for i in range(1, len(labels) - 1)]


async def require_verified(db: AsyncSession, workspace_id: str, hostname: str) -> VerifiedDomain:
    """
    The gate. Returns the record that covers the host, or refuses the scan.

    A host is covered by its own verification, or by a DNS verification of a
    parent domain: whoever controls example.com's DNS controls www.example.com.
    A proof that has aged out is re-checked rather than trusted.
    """
    host = _normalise(hostname)
    rows = await db.execute(
        select(VerifiedDomain).where(
            VerifiedDomain.workspace_id == workspace_id,
            VerifiedDomain.hostname.in_([host, *_parents(host)]),
        )
    )
    records = sorted(rows.scalars(), key=lambda r: -len(r.hostname))  # most specific first
    if not records:
        raise DomainNotVerifiedError(
            f"{host} has not been verified. Prove you control it before Vemirix will "
            "send it any traffic."
        )

    def covers(r: VerifiedDomain) -> bool:
        return r.is_current and (r.hostname == host or r.method == VerificationMethod.DNS_TXT)

    for record in records:
        if covers(record):
            return record
    for record in records:
        if record.verified_at or record.hostname == host:
            record = await verify(db, record)
            if covers(record):
                return record

    exact = next((r for r in records if r.hostname == host), records[0])
    raise DomainNotVerifiedError(
        f"Ownership of {host} could not be confirmed. "
        f"Verification expires after {VERIFICATION_TTL.days} days and must be renewed. "
        f"{exact.last_error or ''}".strip()
    )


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


async def delete_domain(db: AsyncSession, record: VerifiedDomain) -> None:
    await db.delete(record)
    await db.commit()
    logger.info("Domain removed", hostname=record.hostname, workspace_id=record.workspace_id)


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
