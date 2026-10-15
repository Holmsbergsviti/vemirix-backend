"""
Active inspection of a running deployment (DAST).

Active scanning sends real traffic, so these tests pin down two things above
all: that it only ever reports the mild, non-destructive checks it is allowed
to make, and that every request it sends is handed back for the audit log.
"""
from __future__ import annotations

import httpx
import pytest

from app.scanners.web.active import (
    MAX_REQUESTS,
    check_methods,
    check_reflection,
    run_active_scan,
)
from app.services.web.safe_http import Response, UnsafeTargetError


def _response(status=200, headers=None, body="<html></html>", url="https://example.com/") -> Response:
    return Response(
        url=url, status_code=status, headers=httpx.Headers(headers or {}),
        body=body, resolved_ip="93.184.216.34",
    )


# ── Method enumeration ──────────────────────────────────────────────────────

def test_trace_enabled_is_reported_as_cross_site_tracing():
    findings = check_methods(_response(headers={"allow": "GET, POST, TRACE"}))
    assert any("TRACE" in f.title and f.severity == "medium" for f in findings)


def test_write_methods_are_reported_low_as_a_surface_not_a_flaw():
    findings = check_methods(_response(headers={"allow": "GET, PUT, DELETE"}))
    write = [f for f in findings if "Write HTTP methods" in f.title]
    assert len(write) == 1
    assert write[0].severity == "low"
    assert "PUT" in write[0].description and "DELETE" in write[0].description


def test_a_read_only_server_produces_no_method_findings():
    assert check_methods(_response(headers={"allow": "GET, HEAD, OPTIONS"})) == []


def test_missing_allow_header_is_silent():
    assert check_methods(_response(headers={})) == []


# ── Reflection ──────────────────────────────────────────────────────────────

def test_a_marker_echoed_into_html_is_flagged():
    marker = "vmrxprobeABC123"
    finding = check_reflection(_response(
        headers={"content-type": "text/html"}, body=f"<p>{marker}</p>",
    ), marker)
    assert finding is not None and finding.severity == "medium"


def test_a_marker_absent_from_the_body_is_not_flagged():
    finding = check_reflection(_response(
        headers={"content-type": "text/html"}, body="<p>nothing here</p>",
    ), "vmrxprobeABC123")
    assert finding is None


def test_a_marker_in_a_non_html_response_is_not_flagged():
    """JSON that echoes a query value is an API, not reflected XSS."""
    marker = "vmrxprobeABC123"
    finding = check_reflection(_response(
        headers={"content-type": "application/json"}, body=f'{{"q": "{marker}"}}',
    ), marker)
    assert finding is None


# ── The scan, end to end ────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_run_active_scan_records_every_request_it_sends():
    sent: list[tuple[str, str]] = []

    async def fetch(url, method="GET"):
        sent.append((method, url))
        return _response(headers={"allow": "GET, TRACE"})

    result = await run_active_scan("example.com", fetch)

    # One OPTIONS and one reflection probe, both audited with their method.
    methods = {r.method for r in result.requests}
    assert methods == {"OPTIONS", "GET"}
    assert len(result.requests) == len(sent)
    assert all(r.status_code == 200 for r in result.requests)
    # And the TRACE finding from the OPTIONS response made it through.
    assert any("TRACE" in f.title for f in result.findings)


@pytest.mark.asyncio
async def test_run_active_scan_detects_reflection_of_its_own_marker():
    async def fetch(url, method="GET"):
        # Echo the whole query string back inside HTML.
        body = f"<html>{httpx.URL(url).query.decode()}</html>"
        return _response(headers={"content-type": "text/html"}, body=body)

    result = await run_active_scan("example.com", fetch)
    assert any("reflected" in f.title.lower() or "without encoding" in f.title.lower()
               for f in result.findings)


@pytest.mark.asyncio
async def test_a_failed_request_is_still_audited_with_no_status():
    async def fetch(url, method="GET"):
        raise httpx.ConnectError("refused")

    result = await run_active_scan("example.com", fetch)
    assert result.requests, "a request that failed must still be recorded"
    assert all(r.status_code is None for r in result.requests)
    assert result.findings == []


@pytest.mark.asyncio
async def test_an_unsafe_target_aborts_rather_than_being_swallowed():
    """safe_http refusing a target is a caller error, not a finding to record."""
    async def fetch(url, method="GET"):
        raise UnsafeTargetError("resolves to a private address")

    with pytest.raises(UnsafeTargetError):
        await run_active_scan("example.com", fetch)


@pytest.mark.asyncio
async def test_the_request_budget_is_never_exceeded():
    calls = 0

    async def fetch(url, method="GET"):
        nonlocal calls
        calls += 1
        # Advertise many methods but send nothing that would change state.
        return _response(headers={"allow": "GET"})

    await run_active_scan("example.com", fetch)
    assert calls <= MAX_REQUESTS
