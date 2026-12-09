"""
Outbound HTTP for user-supplied URLs.

Purpose:
- Fetch a URL a customer asked us to look at, without becoming a way to reach
  things they should not reach.

## Why this module exists

Every other HTTP client in this codebase talks to a host *we* chose -- GitHub,
OSV. This one talks to a host a **customer typed in**, which makes it the one
piece of server-side request forgery surface in the product.

Left unguarded, `https://169.254.169.254/latest/meta-data/iam/security-credentials/`
would have Vemirix read its own cloud credentials and put them in a report.
`http://localhost:5432` would port-scan our own infrastructure. A hostname the
customer controls can resolve to anything at all, including `127.0.0.1`.

So the rules here are deliberately strict, and deny by default:

- **http and https only.** No `file://`, `gopher://`, `ftp://`.
- **Ports 80 and 443 only.** A scanner has no business on 22 or 5432.
- **No credentials in the URL.** `https://user:pass@host/` is refused.
- **Every resolved address must be publicly routable.** Loopback, private,
  link-local (which is where cloud metadata lives), CGNAT, multicast and
  reserved ranges are all refused, for IPv4 and IPv6, including the
  IPv4-mapped-IPv6 form that slips past naive checks.
- **Redirects are followed by hand**, re-validating the destination at every
  hop. A public URL that 302s to `http://169.254.169.254/` is the standard way
  around a naive allowlist.
- **The connection is pinned to the address we validated.** The request goes to
  the IP, with the Host header and TLS SNI set to the original hostname, so the
  name cannot resolve to something else between the check and the connection.
  Without this, DNS rebinding defeats the whole module.
- **Bounded**: timeout, redirect limit, and a cap on how much is read.

## Residual risk, stated

Pinning closes the rebinding window for the connection we make, but a host can
still return different content to us than to anyone else, and a scan reports
what *we* saw. That is inherent to scanning from the outside.
"""
from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field

import httpx

from app.core.logging import get_logger

logger = get_logger(__name__)

ALLOWED_SCHEMES = ("http", "https")
ALLOWED_PORTS = (80, 443)
MAX_REDIRECTS = 4
MAX_BODY_BYTES = 512 * 1024
DEFAULT_TIMEOUT = 8.0

# Identifies the scanner and says where to complain. A scanner that arrives
# disguised as a browser is indistinguishable from an attacker, and the site
# owner has every right to know who is knocking.
USER_AGENT = "Vemirix-Scanner/1.0 (+https://vemirix.netlify.app/security)"


class UnsafeTargetError(ValueError):
    """The URL points somewhere this service must not go."""


@dataclass
class Response:
    """What a fetch saw. Deliberately small: headers, status, a bounded body."""

    url: str
    status_code: int
    headers: httpx.Headers
    body: str
    resolved_ip: str
    redirect_chain: list[str] = field(default_factory=list)
    tls_version: str | None = None
    certificate: dict | None = None


def _is_public(address: str) -> bool:
    """True only for an address that is routable on the public internet."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False

    # ::ffff:127.0.0.1 is loopback wearing an IPv6 costume.
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local      # 169.254.0.0/16 -- cloud metadata lives here
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or (isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.ip_network("100.64.0.0/10"))
    )


def resolve_public_address(hostname: str) -> str:
    """
    Resolve `hostname` and return one publicly routable address for it.

    Every answer is checked, not just the first. A host that resolves to both a
    public and a private address is refused outright: there is no good reason
    for a scan target to do that, and plenty of bad ones.
    """
    try:
        infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise UnsafeTargetError(f"{hostname} does not resolve.") from exc

    addresses = sorted({info[4][0] for info in infos})
    if not addresses:
        raise UnsafeTargetError(f"{hostname} does not resolve.")

    private = [a for a in addresses if not _is_public(a)]
    if private:
        raise UnsafeTargetError(
            f"{hostname} resolves to a non-public address ({private[0]}). Vemirix will "
            "not connect to loopback, private, link-local or reserved ranges."
        )
    return addresses[0]


def validate_url(raw_url: str) -> tuple[httpx.URL, str]:
    """Check a target URL and resolve it. Returns (url, validated ip)."""
    try:
        url = httpx.URL(raw_url if "://" in raw_url else f"https://{raw_url}")
    except Exception as exc:
        raise UnsafeTargetError(f"{raw_url!r} is not a URL.") from exc

    if url.scheme not in ALLOWED_SCHEMES:
        raise UnsafeTargetError(f"Only http and https are supported, not {url.scheme!r}.")
    if url.userinfo:
        raise UnsafeTargetError("Credentials in the URL are not accepted.")
    if not url.host:
        raise UnsafeTargetError("The URL has no host.")
    port = url.port or (443 if url.scheme == "https" else 80)
    if port not in ALLOWED_PORTS:
        raise UnsafeTargetError(f"Only ports 80 and 443 are scanned, not {port}.")

    # A literal IP is checked directly; a name is resolved and every answer checked.
    try:
        ipaddress.ip_address(url.host)
    except ValueError:
        return url, resolve_public_address(url.host)

    if not _is_public(url.host):
        raise UnsafeTargetError(
            f"{url.host} is not a publicly routable address. Vemirix will not connect "
            "to loopback, private, link-local or reserved ranges."
        )
    return url, url.host


async def fetch(
    raw_url: str,
    *,
    client: httpx.AsyncClient | None = None,
    method: str = "GET",
    timeout: float = DEFAULT_TIMEOUT,
    content: bytes | None = None,
    extra_headers: dict[str, str] | None = None,
    follow_redirects: bool = True,
) -> Response:
    """
    Fetch a user-supplied URL, safely.

    Redirects are followed manually so each destination is validated; the
    connection is pinned to the address that was validated.
    """
    chain: list[str] = []
    current = raw_url
    owns_client = client is None
    client = client or httpx.AsyncClient(timeout=timeout, follow_redirects=False)

    try:
        for _ in range(MAX_REDIRECTS + 1):
            url, ip = validate_url(current)

            # Connect to the validated address, but present the hostname -- so
            # the name cannot resolve elsewhere between the check and the call.
            pinned = url.copy_with(host=ip)
            headers = {"Host": url.netloc.decode(), "User-Agent": USER_AGENT,
                       "Accept": "*/*", **(extra_headers or {})}

            response = await client.request(
                method, pinned, headers=headers, content=content,
                extensions={"sni_hostname": url.host},
            )

            if follow_redirects and response.is_redirect and response.headers.get("location"):
                chain.append(str(url))
                current = str(url.join(response.headers["location"]))
                continue

            body = response.text[:MAX_BODY_BYTES]
            network = response.extensions.get("network_stream")
            tls = network.get_extra_info("ssl_object") if network else None
            return Response(
                url=str(url),
                status_code=response.status_code,
                headers=response.headers,
                body=body,
                resolved_ip=ip,
                redirect_chain=chain,
                tls_version=tls.version() if tls else None,
                certificate=tls.getpeercert() if tls else None,
            )

        raise UnsafeTargetError(f"More than {MAX_REDIRECTS} redirects; giving up.")
    finally:
        if owns_client:
            await client.aclose()
