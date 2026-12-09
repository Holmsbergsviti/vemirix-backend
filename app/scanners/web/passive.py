"""
Passive inspection of a running deployment.

Purpose:
- Look at what a repository's live site actually returns, and report what that
  says about it, without sending anything that could break it.

## Passive means passive

Every request here is one a browser makes anyway: a GET, with no payload, no
injected parameter, no attempt to make the application misbehave. The findings
come from reading responses -- headers, cookies, TLS, whether a path that
should not exist returns content.

That line is deliberate and worth keeping. Active probing (injection payloads,
auth bypass, fuzzing) is a different product with different legal weight, and
mixing them means the cautious half inherits the risk of the other.

Nothing here runs until `require_verified()` has passed for the hostname, and
every request goes through `safe_http`, which refuses anything that is not a
publicly routable host on port 80 or 443.

## The problem that makes or breaks path probing

Asking for `/.env` and getting a 200 does not mean `/.env` exists. A
single-page app answers 200 with its index for *every* path, and a scanner
that does not know this reports a dozen critical exposures on every React site
it sees.

So before probing anything, this fetches a path that cannot exist. If that
returns 200, path probing is abandoned for that host and the scan says so --
an honest "cannot tell" rather than a page of invented findings. Where probing
does proceed, a response still has to *look like the file it claims to be*:
`/.git/HEAD` must contain a ref, `/.env` must look like key-value pairs.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from app.scanners.base import (
    SPECIFICITY_NAMED_CREDENTIAL,
    SPECIFICITY_STRUCTURAL,
    RawFinding,
)
from app.services.web.safe_http import Response, UnsafeTargetError

# A budget, because politeness is part of being allowed to do this at all.
MAX_REQUESTS = 16

# Paths worth asking for, with a signature that says the answer is the real
# file rather than an application's catch-all. Severity assumes the content
# check passed, which is why each one has a signature.
PROBES: list[tuple[str, str, re.Pattern, str, str]] = [
    # path, title, content signature, severity, what it means
    ("/.env", "Environment file served to the public",
     re.compile(r"^\s*[A-Z_][A-Z0-9_]*\s*=", re.M), "critical",
     "A .env file is reachable over HTTP. These hold database URLs, API keys and "
     "signing secrets. Assume every value in it is compromised."),
    ("/.git/config", "Git repository exposed over HTTP",
     re.compile(r"\[core\]|\[remote ", re.I), "critical",
     "The .git directory is being served. The entire repository, including its "
     "history and any credential ever committed to it, can be reconstructed."),
    ("/.git/HEAD", "Git repository exposed over HTTP",
     re.compile(r"^ref:\s+refs/", re.M), "critical",
     "The .git directory is being served. The entire repository, including its "
     "history and any credential ever committed to it, can be reconstructed."),
    ("/.aws/credentials", "AWS credentials file served to the public",
     re.compile(r"aws_access_key_id", re.I), "critical",
     "An AWS credentials file is reachable over HTTP."),
    ("/phpinfo.php", "phpinfo() page is public",
     re.compile(r"phpinfo\(\)|PHP Version", re.I), "high",
     "phpinfo() discloses the full environment: paths, loaded modules, and often "
     "environment variables including credentials."),
    ("/server-status", "Apache server-status is public",
     re.compile(r"Apache Server Status", re.I), "medium",
     "server-status lists active requests and client addresses, which leaks both "
     "internal structure and user traffic."),
    ("/actuator/env", "Spring Actuator env endpoint is public",
     re.compile(r'"(propertySources|activeProfiles)"'), "critical",
     "The Actuator env endpoint discloses the full application configuration, "
     "routinely including credentials."),
    ("/.DS_Store", "macOS .DS_Store served to the public",
     re.compile(r"^\x00\x00\x00\x01Bud1", re.S), "low",
     "A .DS_Store file discloses the directory listing it was created in."),
]

_VERSION_IN_BANNER = re.compile(r"\d+\.\d+")


@dataclass
class PassiveScanResult:
    findings: list[RawFinding]
    requests_made: int
    notes: list[str]


def _finding(
    *, title: str, description: str, severity: str, url: str,
    remediation: str, evidence: str | None = None,
    category: str = "configuration", confidence: str = "high",
    specificity: int = SPECIFICITY_STRUCTURAL,
) -> RawFinding:
    return RawFinding(
        scanner="web", severity=severity, category=category,
        title=title, description=description,
        file_path=url, evidence=evidence, remediation=remediation,
        specificity=specificity, extra={"confidence": confidence},
    )


# ── Header checks ──────────────────────────────────────────────────────────

def check_headers(response: Response) -> list[RawFinding]:
    """Read the response headers of the main page."""
    out: list[RawFinding] = []
    headers = response.headers
    url = response.url
    is_https = url.startswith("https://")

    csp = headers.get("content-security-policy")
    if not csp:
        out.append(_finding(
            title="No Content-Security-Policy", severity="medium", url=url,
            description=(
                "The site sends no Content-Security-Policy. CSP is the control that "
                "limits the damage of a cross-site scripting bug: without it, any "
                "injected script runs with the page's full authority."
            ),
            remediation=(
                "Start with `default-src 'self'` and loosen only where a real "
                "dependency needs it. Report-Only mode first if you are unsure what "
                "will break."
            ),
        ))
    else:
        weaknesses = [d for d in ("'unsafe-inline'", "'unsafe-eval'") if d in csp]
        if weaknesses:
            out.append(_finding(
                title=f"Content-Security-Policy allows {' and '.join(weaknesses)}",
                severity="low", url=url,
                description=(
                    f"The policy includes {' and '.join(weaknesses)}, which permits "
                    "exactly the injected script CSP exists to block. The header is "
                    "present but much of its protection is switched off."
                ),
                evidence=csp[:200],
                remediation="Replace inline scripts with nonces or hashes, then drop the directive.",
            ))

    if is_https:
        hsts = headers.get("strict-transport-security")
        if not hsts:
            out.append(_finding(
                title="No HTTP Strict-Transport-Security", severity="medium", url=url,
                description=(
                    "Without HSTS a browser that has never visited the site over HTTPS "
                    "will try HTTP first, and that first request can be intercepted and "
                    "kept on HTTP for the whole session."
                ),
                remediation="Send `Strict-Transport-Security: max-age=31536000; includeSubDomains`.",
            ))
        else:
            age = re.search(r"max-age=(\d+)", hsts)
            if age and int(age.group(1)) < 15_552_000:   # six months
                out.append(_finding(
                    title="HSTS max-age is short", severity="low", url=url,
                    description=(
                        f"max-age is {age.group(1)} seconds. A short window means the "
                        "protection lapses for anyone who has not visited recently."
                    ),
                    evidence=hsts, remediation="Raise max-age to at least 31536000 (one year).",
                ))

    if headers.get("x-content-type-options", "").lower() != "nosniff":
        out.append(_finding(
            title="No X-Content-Type-Options: nosniff", severity="low", url=url,
            description=(
                "Without nosniff a browser may ignore the declared Content-Type and "
                "guess, which turns an uploaded file into executable script."
            ),
            remediation="Send `X-Content-Type-Options: nosniff`.",
        ))

    frame_ancestors = csp and "frame-ancestors" in csp
    if not headers.get("x-frame-options") and not frame_ancestors:
        out.append(_finding(
            title="No clickjacking protection", severity="medium", url=url,
            description=(
                "Neither X-Frame-Options nor a CSP frame-ancestors directive is set, so "
                "the page can be framed by any site and its clicks harvested."
            ),
            remediation="Send `X-Frame-Options: DENY`, or `frame-ancestors 'none'` in CSP.",
        ))

    if not headers.get("referrer-policy"):
        out.append(_finding(
            title="No Referrer-Policy", severity="low", url=url,
            description=(
                "Without a Referrer-Policy the full URL, including any token or "
                "identifier in the path or query, is sent to every third-party resource "
                "the page loads."
            ),
            remediation="Send `Referrer-Policy: strict-origin-when-cross-origin`.",
        ))

    # The genuinely dangerous CORS combination.
    if (headers.get("access-control-allow-origin") == "*"
            and headers.get("access-control-allow-credentials", "").lower() == "true"):
        out.append(_finding(
            title="CORS allows any origin with credentials", severity="high", url=url,
            description=(
                "Access-Control-Allow-Origin is `*` while Allow-Credentials is true. Any "
                "site can make authenticated requests to this one on a visitor's behalf "
                "and read the responses. Browsers reject this exact pair, but any server "
                "reflecting the Origin header instead of sending `*` would be exploitable."
            ),
            evidence="Access-Control-Allow-Origin: *; Access-Control-Allow-Credentials: true",
            remediation="Name the origins you trust explicitly. Never combine `*` with credentials.",
        ))

    for header in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        value = headers.get(header)
        if value and _VERSION_IN_BANNER.search(value):
            out.append(_finding(
                title=f"Software version disclosed in {header}", severity="low", url=url,
                description=(
                    f"The {header} header reports `{value}`. A version number turns "
                    "looking for an exploitable host into a database query."
                ),
                evidence=f"{header}: {value}",
                remediation=f"Suppress or genericise the {header} header at the proxy.",
            ))

    return out


def check_cookies(response: Response) -> list[RawFinding]:
    """Cookie flags, read from Set-Cookie."""
    out: list[RawFinding] = []
    for raw in response.headers.get_list("set-cookie"):
        name = raw.split("=", 1)[0].strip()
        lowered = raw.lower()
        missing = [
            flag for flag, present in (
                ("Secure", "secure" in lowered),
                ("HttpOnly", "httponly" in lowered),
                ("SameSite", "samesite" in lowered),
            ) if not present
        ]
        if not missing:
            continue
        # Session-ish cookies are the ones that matter; say so rather than
        # treating a UI preference cookie as a breach.
        looks_session = any(
            hint in name.lower() for hint in ("session", "sess", "auth", "token", "jwt", "sid")
        )
        out.append(_finding(
            title=f"Cookie `{name}` is missing {', '.join(missing)}",
            severity="medium" if looks_session else "low",
            url=response.url,
            description=(
                f"The cookie `{name}` is set without {', '.join(missing)}. "
                "Secure keeps it off plaintext connections, HttpOnly keeps it away from "
                "injected script, and SameSite is what stops it riding along on a "
                "cross-site request."
                + (" This cookie's name suggests it carries a session."
                   if looks_session else "")
            ),
            evidence=f"Set-Cookie: {name}=…; {raw.split(';', 1)[1].strip() if ';' in raw else ''}"[:200],
            remediation=f"Set {', '.join(missing)} on this cookie.",
            category="auth" if looks_session else "configuration",
            specificity=SPECIFICITY_NAMED_CREDENTIAL,
        ))
    return out


def check_transport(response: Response, http_response: Response | None) -> list[RawFinding]:
    """TLS version, and whether plain HTTP is redirected."""
    out: list[RawFinding] = []

    if response.tls_version and response.tls_version in ("TLSv1", "TLSv1.1", "SSLv3"):
        out.append(_finding(
            title=f"Obsolete TLS version in use ({response.tls_version})",
            severity="high", url=response.url,
            description=(
                f"The server negotiated {response.tls_version}, which is deprecated and "
                "no longer considered to provide confidentiality."
            ),
            evidence=response.tls_version,
            remediation="Require TLS 1.2 or later and disable everything below it.",
        ))

    if http_response is not None:
        redirected = any(u.startswith("https://") for u in
                         [*http_response.redirect_chain, http_response.url])
        if not redirected and http_response.status_code < 400:
            out.append(_finding(
                title="Plain HTTP is served without redirecting to HTTPS",
                severity="medium", url=http_response.url,
                description=(
                    "The site answers on http:// without redirecting to https://. Any "
                    "request made before a user types the scheme travels in the clear, "
                    "and can be read or modified in transit."
                ),
                remediation="Redirect all HTTP to HTTPS with a 301, and send HSTS.",
            ))
    return out


def check_probe(path: str, title: str, signature: re.Pattern, severity: str,
                meaning: str, response: Response) -> RawFinding | None:
    """A probe counts only when the response looks like the file it claims to be."""
    if response.status_code != 200 or not response.body:
        return None
    if not signature.search(response.body):
        return None
    return _finding(
        title=title, severity=severity, url=response.url,
        description=(
            f"{meaning}\n\nConfirmed by content, not just a 200: the response matches "
            f"what {path} actually looks like, so this is not an application catch-all."
        ),
        # Deliberately not the body. The whole point of the finding is that it
        # contains credentials; storing them would repeat the exposure.
        evidence=f"GET {path} → 200, content matches {path}. Body withheld.",
        remediation=(
            f"Stop serving {path}. Block dot-directories at the web server or CDN, and "
            "treat every credential the file contains as compromised until rotated."
        ),
        category="secrets" if severity == "critical" else "configuration",
        specificity=SPECIFICITY_NAMED_CREDENTIAL,
    )


# ── The run ────────────────────────────────────────────────────────────────

async def _catch_all_body(fetch, base: str) -> str | None:
    """
    Ask for a path that cannot exist.

    If it answers 200, this host returns its application for every URL and path
    probing cannot distinguish a real file from the front end. Returning the
    body lets the caller also spot a host that 404s correctly but still serves
    identical content for everything.
    """
    probe = f"{base}/vemirix-does-not-exist-a7f3c19e"
    try:
        response = await fetch(probe)
    except Exception:
        # Any failure at all means we cannot tell, which is the safe answer:
        # it makes the caller skip probing rather than trust a 200.
        return None
    return response.body if response.status_code == 200 else None


async def run_passive_scan(hostname: str, fetch) -> PassiveScanResult:
    """
    Inspect a verified host and return findings in the shape every other
    scanner produces, so they flow through normalization, scoring, the report
    and the UI without any of those knowing a network was involved.

    `fetch` is injected rather than imported so the tests can drive this
    without a network, and so the caller owns the HTTP client.
    """
    base = f"https://{hostname}"
    findings: list[RawFinding] = []
    notes: list[str] = []
    requests = 0

    try:
        main = await fetch(base + "/")
        requests += 1
    except UnsafeTargetError:
        # A target that fails validation is a caller error, not a finding.
        raise
    except Exception as exc:
        return PassiveScanResult(
            findings=[],
            requests_made=requests,
            notes=[f"{base} could not be reached ({type(exc).__name__}). Nothing was checked."],
        )

    findings += check_headers(main)
    findings += check_cookies(main)

    http_response = None
    try:
        http_response = await fetch(f"http://{hostname}/")
        requests += 1
    except Exception:
        # A host that refuses plain HTTP entirely is the good outcome.
        notes.append("Plain HTTP did not respond, which is the desired behaviour.")
    findings += check_transport(main, http_response)

    catch_all = await _catch_all_body(fetch, base)
    requests += 1
    if catch_all is not None:
        notes.append(
            "Path probing was skipped: this host answers 200 for a URL that cannot "
            "exist, so a 200 for /.env or /.git/config would prove nothing. Common for "
            "single-page applications."
        )
        return PassiveScanResult(findings, requests, notes)

    unreachable: list[str] = []
    for path, title, signature, severity, meaning in PROBES:
        if requests >= MAX_REQUESTS:
            notes.append(f"Stopped after {MAX_REQUESTS} requests; some paths were not checked.")
            break
        try:
            response = await fetch(base + path)
            requests += 1
        except Exception:
            # One path failing (timeout, reset, refused redirect) must not stop
            # the others; say which ones went unchecked rather than drop them.
            unreachable.append(path)
            continue
        finding = check_probe(path, title, signature, severity, meaning, response)
        if finding:
            findings.append(finding)
    if unreachable:
        shown = ", ".join(unreachable[:5]) + (" and more" if len(unreachable) > 5 else "")
        notes.append(f"{len(unreachable)} path(s) could not be fetched and were not checked: {shown}.")

    # One finding per exposure, not one per path that proves it: /.git/config
    # and /.git/HEAD are the same problem said twice.
    seen: set[str] = set()
    deduped: list[RawFinding] = []
    for f in findings:
        if f.title in seen:
            continue
        seen.add(f.title)
        deduped.append(f)

    return PassiveScanResult(deduped, requests, notes)
