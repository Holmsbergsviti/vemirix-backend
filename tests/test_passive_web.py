"""
Passive inspection of a running deployment.

The test that matters most is the catch-all one. A single-page app answers 200
with its index for every path, and a scanner that does not know this reports a
dozen critical exposures on every React site it sees. Everything else here is
ordinary header reading.
"""
from __future__ import annotations

import httpx
import pytest

from app.scanners.web.passive import PROBES, check_cookies, check_headers, run_passive_scan
from app.services.web.safe_http import Response

SECURE_HEADERS = {
    "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
}


def _response(url="https://example.com/", status=200, headers=None, body="<html></html>",
              tls="TLSv1.3", chain=None) -> Response:
    return Response(
        url=url, status_code=status, headers=httpx.Headers(headers or {}),
        body=body, resolved_ip="93.184.216.34", redirect_chain=chain or [],
        tls_version=tls,
    )


# ── Headers ───────────────────────────────────────────────────────────────────

def test_a_well_configured_site_produces_no_header_findings():
    assert check_headers(_response(headers=SECURE_HEADERS)) == []


@pytest.mark.parametrize(("dropped", "expected"), [
    ("content-security-policy", "No Content-Security-Policy"),
    ("strict-transport-security", "No HTTP Strict-Transport-Security"),
    ("x-content-type-options", "No X-Content-Type-Options"),
    ("referrer-policy", "No Referrer-Policy"),
])
def test_each_missing_header_is_reported(dropped, expected):
    headers = {k: v for k, v in SECURE_HEADERS.items() if k != dropped}
    titles = [f.title for f in check_headers(_response(headers=headers))]
    assert any(expected in t for t in titles), titles


def test_csp_frame_ancestors_counts_as_clickjacking_protection():
    """X-Frame-Options is not the only way to do this, and the modern way is CSP."""
    headers = dict(SECURE_HEADERS)
    assert not any("clickjacking" in f.title for f in check_headers(_response(headers=headers)))

    headers["content-security-policy"] = "default-src 'self'"     # no frame-ancestors
    titles = [f.title for f in check_headers(_response(headers=headers))]
    assert any("clickjacking" in t for t in titles), titles


def test_hsts_is_not_expected_over_plain_http():
    """Asking for HSTS on an http:// response is noise, not a finding."""
    headers = {k: v for k, v in SECURE_HEADERS.items() if k != "strict-transport-security"}
    findings = check_headers(_response(url="http://example.com/", headers=headers))
    assert not any("Strict-Transport-Security" in f.title for f in findings)


def test_wildcard_cors_with_credentials_is_high():
    headers = dict(SECURE_HEADERS, **{
        "access-control-allow-origin": "*",
        "access-control-allow-credentials": "true",
    })
    findings = [f for f in check_headers(_response(headers=headers)) if "CORS" in f.title]
    assert len(findings) == 1
    assert findings[0].severity == "high"


def test_wildcard_cors_without_credentials_is_not_reported():
    """`*` alone is how a public API is meant to look."""
    headers = dict(SECURE_HEADERS, **{"access-control-allow-origin": "*"})
    assert not any("CORS" in f.title for f in check_headers(_response(headers=headers)))


def test_a_version_banner_is_reported_but_a_bare_product_name_is_not():
    with_version = dict(SECURE_HEADERS, **{"server": "nginx/1.18.0"})
    assert any("version" in f.title for f in check_headers(_response(headers=with_version)))

    without = dict(SECURE_HEADERS, **{"server": "nginx"})
    assert not any("version" in f.title for f in check_headers(_response(headers=without)))


# ── Cookies ───────────────────────────────────────────────────────────────────

def test_a_fully_flagged_cookie_is_not_reported():
    headers = {"set-cookie": "sid=abc; Secure; HttpOnly; SameSite=Lax; Path=/"}
    assert check_cookies(_response(headers=headers)) == []


def test_a_session_cookie_missing_flags_outranks_a_preference_cookie():
    session = check_cookies(_response(headers={"set-cookie": "session_id=abc; Path=/"}))
    preference = check_cookies(_response(headers={"set-cookie": "theme=dark; Path=/"}))
    assert session[0].severity == "medium"
    assert session[0].category == "auth"
    assert preference[0].severity == "low"


def test_cookie_findings_name_the_missing_flags():
    findings = check_cookies(_response(headers={"set-cookie": "sid=abc; HttpOnly"}))
    assert "Secure" in findings[0].title and "SameSite" in findings[0].title
    assert "HttpOnly" not in findings[0].title


# ── Path probing, and the catch-all problem ───────────────────────────────────

class FakeHost:
    """A host that answers a fixed map of paths, and 404s the rest."""

    def __init__(self, pages: dict[str, tuple[int, str]], catch_all: str | None = None):
        self.pages = pages
        self.catch_all = catch_all
        self.requested: list[str] = []

    async def __call__(self, url: str) -> Response:
        self.requested.append(url)
        path = url.split("example.com", 1)[1] or "/"
        if path in self.pages:
            status, body = self.pages[path]
            return _response(url=url, status=status, body=body, headers=SECURE_HEADERS)
        if self.catch_all is not None:
            return _response(url=url, status=200, body=self.catch_all, headers=SECURE_HEADERS)
        return _response(url=url, status=404, body="Not Found", headers=SECURE_HEADERS)


@pytest.mark.asyncio
async def test_a_single_page_app_does_not_produce_invented_exposures():
    """
    This host answers 200 with its index for every path. Without catch-all
    detection every probe below would be reported as a critical exposure.
    """
    host = FakeHost(pages={"/": (200, "<html>app</html>")}, catch_all="<html>app</html>")
    result = await run_passive_scan("example.com", host)

    assert not any(f.severity == "critical" for f in result.findings)
    assert any("Path probing was skipped" in n for n in result.notes)
    # It stopped probing rather than walking the whole list.
    assert not any("/.env" in u for u in host.requested)


@pytest.mark.asyncio
async def test_a_real_exposed_env_file_is_critical():
    host = FakeHost(pages={
        "/": (200, "<html></html>"),
        "/.env": (200, "DATABASE_URL=postgres://u:p@h/db\nSTRIPE_SECRET_KEY=sk_live_x\n"),
    })
    result = await run_passive_scan("example.com", host)
    env = [f for f in result.findings if ".env" in f.title or "Environment file" in f.title]
    assert len(env) == 1
    assert env[0].severity == "critical"


@pytest.mark.asyncio
async def test_the_body_of_an_exposed_file_is_never_stored():
    """
    The finding exists because the file holds credentials. Putting them in the
    evidence would repeat the exposure into our own database and PDF.
    """
    secret = "STRIPE_SECRET_KEY=sk_live_9Kq3ZmT7wR2bXvN8sL5cH1dG"
    host = FakeHost(pages={"/": (200, "<html></html>"), "/.env": (200, secret + "\n")})
    result = await run_passive_scan("example.com", host)
    for f in result.findings:
        assert "sk_live_9Kq3" not in (f.evidence or "")
        assert "sk_live_9Kq3" not in (f.description or "")


@pytest.mark.asyncio
async def test_a_200_that_does_not_look_like_the_file_is_not_reported():
    """A 200 is not evidence; content that matches the file is."""
    host = FakeHost(pages={
        "/": (200, "<html></html>"),
        "/.env": (200, "<html><body>Sorry, page not found</body></html>"),
    })
    result = await run_passive_scan("example.com", host)
    assert not any(f.severity == "critical" for f in result.findings)


@pytest.mark.asyncio
async def test_git_exposure_is_reported_once_not_per_path():
    """/.git/config and /.git/HEAD are the same problem said twice."""
    host = FakeHost(pages={
        "/": (200, "<html></html>"),
        "/.git/config": (200, "[core]\n\trepositoryformatversion = 0\n"),
        "/.git/HEAD": (200, "ref: refs/heads/main\n"),
    })
    result = await run_passive_scan("example.com", host)
    git = [f for f in result.findings if "Git repository exposed" in f.title]
    assert len(git) == 1


@pytest.mark.asyncio
async def test_the_request_budget_is_respected():
    host = FakeHost(pages={"/": (200, "<html></html>")})
    result = await run_passive_scan("example.com", host)
    assert result.requests_made <= 16
    assert len(host.requested) == result.requests_made


@pytest.mark.asyncio
async def test_an_unreachable_host_reports_nothing_rather_than_guessing():
    async def refuses(url: str) -> Response:
        raise httpx.ConnectError("no route")

    result = await run_passive_scan("example.com", refuses)
    assert result.findings == []
    assert any("could not be reached" in n for n in result.notes)


@pytest.mark.asyncio
async def test_plain_http_without_a_redirect_is_reported():
    host = FakeHost(pages={"/": (200, "<html></html>")})
    result = await run_passive_scan("example.com", host)
    assert any("Plain HTTP" in f.title for f in result.findings)


def test_every_probe_has_a_content_signature():
    """
    A probe without one reports on status code alone, which is how a scanner
    ends up claiming every SPA leaks its .env.
    """
    for path, title, signature, severity, meaning in PROBES:
        assert signature is not None, path
        assert severity in ("critical", "high", "medium", "low"), path
        assert meaning.strip(), path
