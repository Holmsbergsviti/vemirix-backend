"""
Active inspection of a running deployment (DAST).

Unlike the passive scanner next door, this one sends requests a browser would
not: it probes the running site to see how it behaves. That makes it a
different product with different weight, so it runs under three locks, every
one enforced by the caller before this module is ever entered:

1. A kill switch (`settings.live_scans_enabled`). Off by default.
2. Domain ownership: `require_verified()` must pass for the host.
3. Everything still goes through `safe_http`, so only a publicly routable
   host on port 80/443 is ever contacted.

Even behind those locks, what this module itself sends is deliberately mild
and non-destructive:

- It asks the server which HTTP methods it allows (an `OPTIONS` request) and
  reports dangerous ones (`TRACE`, and the write verbs `PUT`/`DELETE`/`PATCH`).
  It never *calls* those methods.
- It sends one harmless, unique marker in a query string and checks whether the
  response echoes it back without encoding -- the tell-tale of reflected input.
  The marker contains no script, no markup and no payload; it cannot change
  state or damage anything.

Every request made is returned to the caller as an `AuditedRequest`, so the
worker can write an audit row for each: active scanning without a record of
what was sent is exactly what the locks exist to prevent.
"""
from __future__ import annotations

import secrets
from dataclasses import dataclass, field

from app.scanners.base import RawFinding
from app.services.web.safe_http import Response, UnsafeTargetError

# A small, polite budget. Active traffic earns far less latitude than passive.
MAX_REQUESTS = 8

# Write verbs worth reporting when a server advertises them via Allow. They do
# not prove a vulnerability, only a surface worth a look, so they stay low.
_RISKY_METHODS = {"PUT", "DELETE", "PATCH", "CONNECT"}


@dataclass
class AuditedRequest:
    """One request the active scan sent, for the audit log."""

    method: str
    path: str
    status_code: int | None


@dataclass
class ActiveScanResult:
    findings: list[RawFinding]
    requests: list[AuditedRequest] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _allowed_methods(response: Response) -> set[str]:
    allow = response.headers.get("allow") or response.headers.get("Allow") or ""
    return {m.strip().upper() for m in allow.split(",") if m.strip()}


def check_methods(response: Response) -> list[RawFinding]:
    methods = _allowed_methods(response)
    findings: list[RawFinding] = []
    if "TRACE" in methods:
        findings.append(RawFinding(
            scanner="web", severity="medium", category="other",
            title="HTTP TRACE is enabled",
            description=(
                "The server's Allow header lists TRACE. TRACE echoes the request "
                "back, which combined with a scripting flaw enables Cross-Site "
                "Tracing to read headers a page's own script cannot, such as "
                "HttpOnly cookies."
            ),
            remediation="Disable the TRACE method at the web server or proxy.",
            extra={"confidence": "high"},
        ))
    risky = methods & _RISKY_METHODS
    if risky:
        findings.append(RawFinding(
            scanner="web", severity="low", category="other",
            title="Write HTTP methods are advertised",
            description=(
                "The server's Allow header lists "
                f"{', '.join(sorted(risky))}. If these are reachable without "
                "authentication they let a client change or remove content. This "
                "is a surface to check, not proof of a flaw: Vemirix only read the "
                "advertised methods, it did not call them."
            ),
            remediation=(
                "Confirm these methods require authentication, or disable the ones "
                "the application does not use."
            ),
            extra={"confidence": "medium"},
        ))
    return findings


def check_reflection(response: Response, marker: str) -> RawFinding | None:
    """A marker echoed verbatim into an HTML response is reflected unescaped."""
    content_type = (response.headers.get("content-type") or "").lower()
    if "html" not in content_type:
        return None
    if marker not in response.body:
        return None
    return RawFinding(
        scanner="web", severity="medium", category="sast",
        title="Request input is reflected without encoding",
        description=(
            "A unique value sent in the query string came back unchanged inside "
            "an HTML response. Input reflected without output encoding is the "
            "basis of reflected cross-site scripting. Vemirix sent only a harmless "
            "marker, not a script, so this flags the behaviour, not a confirmed "
            "exploit."
        ),
        remediation=(
            "Contextually encode all request-derived values written into HTML, and "
            "set a Content-Security-Policy as defence in depth."
        ),
        extra={"confidence": "medium"},
    )


async def run_active_scan(hostname: str, fetch) -> ActiveScanResult:
    """
    Actively probe a verified host and return findings in the shape every other
    scanner produces.

    `fetch(url, method="GET")` is injected so tests drive this without a
    network and the caller owns the HTTP client. The caller must already have
    passed the kill switch and `require_verified` for `hostname`.
    """
    base = f"https://{hostname}"
    findings: list[RawFinding] = []
    requests: list[AuditedRequest] = []
    notes: list[str] = []

    async def send(path: str, method: str = "GET") -> Response | None:
        if len(requests) >= MAX_REQUESTS:
            return None
        try:
            response = await fetch(base + path, method=method)
        except UnsafeTargetError:
            # A target that fails validation is a caller error, not a finding.
            raise
        except Exception:
            requests.append(AuditedRequest(method, path, None))
            return None
        requests.append(AuditedRequest(method, path, response.status_code))
        return response

    # 1. Which methods does the server say it allows?
    options = await send("/", method="OPTIONS")
    if options is not None:
        findings += check_methods(options)
    else:
        notes.append("The server did not answer an OPTIONS request; methods were not enumerated.")

    # 2. Does the site reflect request input back without encoding it?
    marker = f"vmrxprobe{secrets.token_hex(8)}"
    reflected = await send(f"/?vemirix_probe={marker}")
    if reflected is not None:
        finding = check_reflection(reflected, marker)
        if finding:
            findings.append(finding)

    return ActiveScanResult(findings=findings, requests=requests, notes=notes)
