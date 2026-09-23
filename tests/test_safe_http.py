"""
Server-side request forgery guards.

This is the one place in the product that fetches a URL a customer supplied, so
it is the one place SSRF can live. These tests are the guard rail: each refusal
below is an attack that has been used against a scanner before.
"""
from __future__ import annotations

import httpx
import pytest

from app.services.web import safe_http
from app.services.web.safe_http import UnsafeTargetError, _is_public, validate_url

# ── Address classification ────────────────────────────────────────────────────

@pytest.mark.parametrize("address", [
    "127.0.0.1", "127.1.2.3",              # loopback
    "10.0.0.5", "172.16.3.4", "192.168.1.1",  # private
    "169.254.169.254",                     # cloud metadata, the classic target
    "100.64.0.1",                          # carrier-grade NAT
    "0.0.0.0", "224.0.0.1", "240.0.0.1",   # unspecified, multicast, reserved
    "::1", "fc00::1", "fe80::1",           # IPv6 loopback, unique-local, link-local
    "::ffff:127.0.0.1",                    # loopback wearing an IPv6 costume
    "::ffff:169.254.169.254",
])
def test_non_public_addresses_are_rejected(address):
    assert _is_public(address) is False


@pytest.mark.parametrize("address", ["93.184.216.34", "8.8.8.8", "2606:2800:220:1::1"])
def test_public_addresses_are_allowed(address):
    assert _is_public(address) is True


# ── URL validation ────────────────────────────────────────────────────────────

@pytest.mark.parametrize(("url", "because"), [
    ("file:///etc/passwd", "scheme"),
    ("gopher://example.com/", "scheme"),
    ("ftp://example.com/", "scheme"),
    ("https://user:password@example.com/", "credentials"),
    ("https://example.com:22/", "port"),
    ("https://example.com:5432/", "port"),
    ("http://127.0.0.1/", "loopback"),
    ("http://169.254.169.254/latest/meta-data/", "metadata endpoint"),
    ("http://[::1]/", "IPv6 loopback"),
    ("http://10.1.2.3/", "private range"),
])
def test_unsafe_urls_are_refused(url, because):
    with pytest.raises(UnsafeTargetError):
        validate_url(url)


def test_a_bare_hostname_is_treated_as_https(monkeypatch):
    monkeypatch.setattr(safe_http, "resolve_public_address", lambda h: "93.184.216.34")
    url, ip = validate_url("example.com")
    assert url.scheme == "https"
    assert ip == "93.184.216.34"


def test_a_host_resolving_to_a_private_address_is_refused(monkeypatch):
    """
    The name is public, the answer is not. This is how an attacker reaches
    localhost without ever typing it.
    """
    def fake_getaddrinfo(host, *a, **kw):
        return [(None, None, None, "", ("127.0.0.1", 0))]

    monkeypatch.setattr(safe_http.socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(UnsafeTargetError, match="non-public"):
        validate_url("https://evil.example.com/")


def test_a_host_resolving_to_both_public_and_private_is_refused(monkeypatch):
    """No legitimate scan target does this, and plenty of illegitimate ones do."""
    def fake_getaddrinfo(host, *a, **kw):
        return [(None, None, None, "", ("93.184.216.34", 0)),
                (None, None, None, "", ("10.0.0.1", 0))]

    monkeypatch.setattr(safe_http.socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(UnsafeTargetError, match="non-public"):
        validate_url("https://split-horizon.example.com/")


# ── Fetching ──────────────────────────────────────────────────────────────────

def _client(handler) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=False)


@pytest.mark.asyncio
async def test_fetch_pins_the_connection_and_sends_the_hostname(monkeypatch):
    """
    The request must go to the validated IP with the original Host and SNI.
    Resolving again at connection time is what DNS rebinding exploits.
    """
    monkeypatch.setattr(safe_http, "resolve_public_address", lambda h: "93.184.216.34")
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["host_header"] = request.headers["host"]
        seen["connected_to"] = request.url.host
        seen["sni"] = request.extensions.get("sni_hostname")
        seen["user_agent"] = request.headers["user-agent"]
        return httpx.Response(200, text="ok")

    result = await safe_http.fetch("https://example.com/x", client=_client(handler))

    assert seen["connected_to"] == "93.184.216.34"
    assert seen["host_header"] == "example.com"
    assert seen["sni"] == "example.com"
    assert "Vemirix-Scanner" in seen["user_agent"]
    assert result.status_code == 200
    assert result.resolved_ip == "93.184.216.34"


@pytest.mark.asyncio
async def test_a_redirect_into_a_private_range_is_refused(monkeypatch):
    """
    A public URL that 302s to the metadata endpoint is the standard way past a
    check that only looks at the URL the user typed.
    """
    monkeypatch.setattr(safe_http, "resolve_public_address", lambda h: "93.184.216.34")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "http://169.254.169.254/latest/"})

    with pytest.raises(UnsafeTargetError):
        await safe_http.fetch("https://example.com/", client=_client(handler))


@pytest.mark.asyncio
async def test_redirects_are_followed_and_recorded(monkeypatch):
    monkeypatch.setattr(safe_http, "resolve_public_address", lambda h: "93.184.216.34")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/":
            return httpx.Response(301, headers={"location": "/final"})
        return httpx.Response(200, text="arrived")

    result = await safe_http.fetch("https://example.com/", client=_client(handler))
    assert result.status_code == 200
    assert result.body == "arrived"
    assert result.redirect_chain == ["https://example.com/"]


@pytest.mark.asyncio
async def test_a_redirect_loop_terminates(monkeypatch):
    monkeypatch.setattr(safe_http, "resolve_public_address", lambda h: "93.184.216.34")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "/again"})

    with pytest.raises(UnsafeTargetError, match="redirects"):
        await safe_http.fetch("https://example.com/", client=_client(handler))


@pytest.mark.asyncio
async def test_a_huge_response_is_truncated(monkeypatch):
    monkeypatch.setattr(safe_http, "resolve_public_address", lambda h: "93.184.216.34")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="A" * (safe_http.MAX_BODY_BYTES * 3))

    result = await safe_http.fetch("https://example.com/", client=_client(handler))
    assert len(result.body) == safe_http.MAX_BODY_BYTES
