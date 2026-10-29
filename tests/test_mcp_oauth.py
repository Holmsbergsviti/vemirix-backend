"""
OAuth for the MCP server: metadata, client registration, consent, PKCE code
exchange, refresh rotation and reuse detection, and that an OAuth connection
is an API key in every other respect (listed, scoped, revocable).
"""
from __future__ import annotations

import base64
import hashlib
import secrets
from urllib.parse import parse_qs, urlsplit

import pytest
from httpx import AsyncClient

from app.core.config import settings

REDIRECT = "https://claude.ai/api/mcp/auth_callback"


def _pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


async def _register(client: AsyncClient, **extra) -> str:
    resp = await client.post("/oauth/register", json={
        "client_name": "Claude", "redirect_uris": [REDIRECT], "token_endpoint_auth_method": "none", **extra,
    })
    assert resp.status_code == 201, resp.text
    return resp.json()["client_id"]


async def _authorize(client, client_id, challenge, **params) -> str:
    resp = await client.get("/oauth/authorize", params={
        "response_type": "code", "client_id": client_id, "redirect_uri": REDIRECT,
        "code_challenge": challenge, "code_challenge_method": "S256", "state": "st4te",
        "scope": "read scan", "resource": f"{settings.app_base_url.rstrip('/')}/mcp", **params,
    })
    assert resp.status_code == 302, resp.text
    return resp.headers["location"]


def _query(url: str) -> dict[str, str]:
    return {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}


async def _connect(client, auth_headers, workspace_id, scopes=None) -> tuple[str, dict]:
    client_id = await _register(client)
    verifier, challenge = _pkce()
    consent = await _authorize(client, client_id, challenge)
    request = _query(consent)["request"]
    resp = await client.post("/api/v1/connect/decision", headers=auth_headers, json={
        "request": request, "approve": True, "workspace_id": workspace_id, "scopes": scopes,
    })
    assert resp.status_code == 200, resp.text
    back = _query(resp.json()["redirect_to"])
    assert back["state"] == "st4te"
    resp = await client.post("/oauth/token", data={
        "grant_type": "authorization_code", "code": back["code"], "client_id": client_id,
        "redirect_uri": REDIRECT, "code_verifier": verifier,
    })
    assert resp.status_code == 200, resp.text
    assert resp.headers["cache-control"] == "no-store"
    return client_id, resp.json()


def _rpc(token: str, method: str = "tools/list") -> dict:
    return {"json": {"jsonrpc": "2.0", "id": 1, "method": method},
            "headers": {"Authorization": f"Bearer {token}"}}


@pytest.mark.asyncio
async def test_metadata_and_401_challenge(client):
    base = settings.app_base_url.rstrip("/")
    pr = (await client.get("/.well-known/oauth-protected-resource/mcp")).json()
    assert pr["resource"] == f"{base}/mcp" and pr["authorization_servers"] == [base]
    asm = (await client.get("/.well-known/oauth-authorization-server")).json()
    assert asm["issuer"] == base
    assert asm["code_challenge_methods_supported"] == ["S256"]
    assert asm["token_endpoint"].endswith("/oauth/token")

    resp = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert resp.status_code == 401
    assert 'resource_metadata="' in resp.headers["www-authenticate"]
    resp = await client.post("/mcp", **_rpc("vmo_nope"))
    assert resp.status_code == 401 and 'error="invalid_token"' in resp.headers["www-authenticate"]


@pytest.mark.asyncio
@pytest.mark.parametrize("uris,ok", [
    (["https://claude.ai/api/mcp/auth_callback"], True),
    (["http://localhost:6274/oauth/callback"], True),
    (["http://127.0.0.1:33418/cb"], True),
    (["cursor://anysphere.cursor-retrieval/oauth/callback"], True),
    (["http://evil.example/cb"], False),
    (["javascript:alert(1)"], False),
    (["https://claude.ai/cb#frag"], False),
    ([], False),
])
async def test_redirect_uri_rules(client, uris, ok):
    resp = await client.post("/oauth/register", json={"client_name": "x", "redirect_uris": uris})
    assert (resp.status_code == 201) is ok, resp.text
    if not ok:
        assert resp.json()["error"] in ("invalid_redirect_uri", "invalid_client_metadata")


@pytest.mark.asyncio
async def test_confidential_clients_refused(client):
    resp = await client.post("/oauth/register", json={
        "redirect_uris": [REDIRECT], "token_endpoint_auth_method": "client_secret_basic",
    })
    assert resp.status_code == 400


@pytest.mark.asyncio
async def test_full_flow_then_tools(client, auth_headers, test_workspace):
    _, tokens = await _connect(client, auth_headers, test_workspace.id)
    assert tokens["access_token"].startswith("vmo_") and tokens["refresh_token"].startswith("vmr_")
    assert tokens["scope"] == "read scan"
    resp = await client.post("/mcp", **_rpc(tokens["access_token"]))
    names = {t["name"] for t in resp.json()["result"]["tools"]}
    assert "start_scan" in names and "dismiss_finding" not in names

    # The connection is a key: listed by name, and revoking it ends access.
    keys = (await client.get(f"/api/v1/workspaces/{test_workspace.id}/api-keys", headers=auth_headers)).json()
    conn = [k for k in keys if k["name"] == "Claude"]
    assert len(conn) == 1 and conn[0]["oauth_client"] is True
    await client.delete(f"/api/v1/workspaces/{test_workspace.id}/api-keys/{conn[0]['id']}", headers=auth_headers)
    assert (await client.post("/mcp", **_rpc(tokens["access_token"]))).status_code == 401


@pytest.mark.asyncio
async def test_person_can_narrow_scopes_but_not_widen(client, auth_headers, test_workspace):
    _, tokens = await _connect(client, auth_headers, test_workspace.id, scopes=["read"])
    assert tokens["scope"] == "read"

    client_id = await _register(client)
    _, challenge = _pkce()
    request = _query(await _authorize(client, client_id, challenge))["request"]
    resp = await client.post("/api/v1/connect/decision", headers=auth_headers, json={
        "request": request, "approve": True, "workspace_id": test_workspace.id, "scopes": ["read", "triage"],
    })
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_preview_and_deny(client, auth_headers, test_workspace):
    client_id = await _register(client)
    _, challenge = _pkce()
    request = _query(await _authorize(client, client_id, challenge))["request"]
    p = (await client.post("/api/v1/connect/preview", headers=auth_headers, json={"request": request})).json()
    assert p["client_name"] == "Claude" and p["redirect_host"] == "claude.ai" and p["scopes"] == ["read", "scan"]
    assert (await client.post("/api/v1/connect/preview", json={"request": request})).status_code == 401

    resp = await client.post("/api/v1/connect/decision", headers=auth_headers,
                             json={"request": request, "approve": False})
    back = _query(resp.json()["redirect_to"])
    assert back["error"] == "access_denied" and back["state"] == "st4te"


@pytest.mark.asyncio
async def test_cannot_consent_for_a_foreign_workspace(client, auth_headers):
    client_id = await _register(client)
    _, challenge = _pkce()
    request = _query(await _authorize(client, client_id, challenge))["request"]
    resp = await client.post("/api/v1/connect/decision", headers=auth_headers, json={
        "request": request, "approve": True, "workspace_id": "00000000-0000-0000-0000-000000000000",
    })
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_authorize_errors(client):
    client_id = await _register(client)
    _, challenge = _pkce()
    # Unknown client or redirect: shown, never redirected.
    resp = await client.get("/oauth/authorize", params={"client_id": "vmc_nope", "response_type": "code"})
    assert resp.status_code == 400 and "text/html" in resp.headers["content-type"]
    resp = await client.get("/oauth/authorize", params={
        "client_id": client_id, "redirect_uri": "https://evil.example/cb", "response_type": "code",
    })
    assert resp.status_code == 400
    # Known redirect: errors go back to the client.
    loc = await _authorize(client, client_id, challenge, code_challenge_method="plain")
    assert loc.startswith(REDIRECT) and _query(loc)["error"] == "invalid_request"
    loc = await _authorize(client, client_id, challenge, resource="https://other.example/mcp")
    assert _query(loc)["error"] == "invalid_target"
    loc = await _authorize(client, client_id, challenge, scope="read admin")
    assert _query(loc)["error"] == "invalid_scope"


@pytest.mark.asyncio
async def test_code_needs_pkce_and_is_single_use(client, auth_headers, test_workspace):
    client_id = await _register(client)
    verifier, challenge = _pkce()
    request = _query(await _authorize(client, client_id, challenge))["request"]
    resp = await client.post("/api/v1/connect/decision", headers=auth_headers, json={
        "request": request, "approve": True, "workspace_id": test_workspace.id,
    })
    code = _query(resp.json()["redirect_to"])["code"]
    form = {"grant_type": "authorization_code", "code": code, "client_id": client_id, "redirect_uri": REDIRECT}

    bad = await client.post("/oauth/token", data={**form, "code_verifier": secrets.token_urlsafe(48)})
    assert bad.status_code == 400 and bad.json()["error"] == "invalid_grant"
    good = await client.post("/oauth/token", data={**form, "code_verifier": verifier})
    assert good.status_code == 200
    access = good.json()["access_token"]

    # Replaying the code revokes what it produced.
    again = await client.post("/oauth/token", data={**form, "code_verifier": verifier})
    assert again.status_code == 400
    assert (await client.post("/mcp", **_rpc(access))).status_code == 401


@pytest.mark.asyncio
async def test_refresh_rotates_and_reuse_revokes(client, auth_headers, test_workspace):
    client_id, tokens = await _connect(client, auth_headers, test_workspace.id)
    form = {"grant_type": "refresh_token", "client_id": client_id}
    r1 = await client.post("/oauth/token", data={**form, "refresh_token": tokens["refresh_token"]})
    assert r1.status_code == 200
    fresh = r1.json()
    assert fresh["refresh_token"] != tokens["refresh_token"]
    assert (await client.post("/mcp", **_rpc(fresh["access_token"]))).status_code == 200

    # The old refresh token again: someone else has it. End the connection.
    r2 = await client.post("/oauth/token", data={**form, "refresh_token": tokens["refresh_token"]})
    assert r2.status_code == 400 and r2.json()["error"] == "invalid_grant"
    assert (await client.post("/mcp", **_rpc(fresh["access_token"]))).status_code == 401
    r3 = await client.post("/oauth/token", data={**form, "refresh_token": fresh["refresh_token"]})
    assert r3.status_code == 400


@pytest.mark.asyncio
async def test_reconnecting_replaces_the_old_connection(client, auth_headers, test_workspace):
    # Same client id twice: register once, consent twice.
    client_id = await _register(client)

    async def once():
        verifier, challenge = _pkce()
        request = _query(await _authorize(client, client_id, challenge))["request"]
        resp = await client.post("/api/v1/connect/decision", headers=auth_headers, json={
            "request": request, "approve": True, "workspace_id": test_workspace.id,
        })
        code = _query(resp.json()["redirect_to"])["code"]
        return (await client.post("/oauth/token", data={
            "grant_type": "authorization_code", "code": code, "client_id": client_id,
            "redirect_uri": REDIRECT, "code_verifier": verifier,
        })).json()

    first = await once()
    second = await once()
    assert (await client.post("/mcp", **_rpc(first["access_token"]))).status_code == 401
    assert (await client.post("/mcp", **_rpc(second["access_token"]))).status_code == 200
    keys = (await client.get(f"/api/v1/workspaces/{test_workspace.id}/api-keys", headers=auth_headers)).json()
    assert sum(1 for k in keys if k["oauth_client"]) == 1


@pytest.mark.asyncio
async def test_access_token_works_on_agent_rest_too(client, auth_headers, test_workspace):
    _, tokens = await _connect(client, auth_headers, test_workspace.id)
    resp = await client.get("/api/v1/agent/whoami", headers={"Authorization": f"Bearer {tokens['access_token']}"})
    assert resp.status_code == 200 and resp.json()["key_name"] == "Claude"
