"""
OAuth endpoints for MCP clients, at the server root as the MCP spec expects.

Purpose:
- /.well-known/oauth-protected-resource[/mcp]  where to sign in (RFC 9728)
- /.well-known/oauth-authorization-server     how to sign in (RFC 8414)
- POST /oauth/register                         Dynamic Client Registration
- GET  /oauth/authorize                        to the app's consent page
- POST /oauth/token                            code / refresh -> tokens

Errors use the OAuth shape ({"error", "error_description"}), not the app's,
because the readers are OAuth client libraries. The logic is in
app/services/mcp_oauth_service.py; the consent page's own endpoints, which
take a person's session, are in app/api/v1/endpoints/connect.py.
"""
from __future__ import annotations

import json

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from app.api.deps import DBDep
from app.services import mcp_oauth_service as svc
from app.services.mcp_oauth_service import OAuthError

router = APIRouter(tags=["mcp-oauth"])

# Tokens and their metadata must never be cached by a proxy or the client.
_NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}


def _oauth_error(exc: OAuthError) -> JSONResponse:
    headers = dict(_NO_STORE)
    if exc.status == 401:
        headers["WWW-Authenticate"] = 'Basic realm="vemirix"'
    return JSONResponse({"error": exc.error, "error_description": exc.description},
                        status_code=exc.status, headers=headers)


@router.get("/.well-known/oauth-protected-resource")
@router.get("/.well-known/oauth-protected-resource/mcp")
async def protected_resource_metadata():
    return JSONResponse(svc.protected_resource_metadata())


@router.get("/.well-known/oauth-authorization-server")
@router.get("/.well-known/oauth-authorization-server/mcp")
async def authorization_server_metadata():
    return JSONResponse(svc.authorization_server_metadata())


@router.post("/oauth/register", status_code=201)
async def register(request: Request, db: DBDep):
    try:
        body = json.loads(await request.body() or b"{}")
    except (json.JSONDecodeError, UnicodeDecodeError):
        return _oauth_error(OAuthError("invalid_client_metadata", "The body must be JSON."))
    try:
        out = await svc.register_client(db, body)
    except OAuthError as exc:
        return _oauth_error(exc)
    return JSONResponse(out, status_code=201, headers=_NO_STORE)


@router.get("/oauth/authorize")
async def authorize(request: Request, db: DBDep):
    result = await svc.authorize(db, dict(request.query_params))
    if result.error is not None:
        # The client or its redirect URI is not trusted, so the error is shown
        # here rather than sent anywhere (RFC 6749 4.1.2.1).
        return HTMLResponse(
            "<!doctype html><meta charset=utf-8><title>Vemirix: cannot connect</title>"
            "<body style='font:15px system-ui;max-width:32rem;margin:4rem auto;padding:0 1rem'>"
            "<h1 style='font-size:20px'>This app cannot connect to Vemirix</h1>"
            f"<p>{_escape(result.error.description)}</p>"
            "<p>Start the connection again from the app. If it keeps failing, "
            "remove the Vemirix connector there and add it again.</p>",
            status_code=400,
        )
    return RedirectResponse(result.redirect_to, status_code=302)


def _escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


@router.post("/oauth/token")
async def token(request: Request, db: DBDep):
    form = {k: v for k, v in (await request.form()).items() if isinstance(v, str)}
    grant = form.get("grant_type")
    try:
        if grant == "authorization_code":
            out = await svc.exchange_code(db, form)
        elif grant == "refresh_token":
            out = await svc.refresh(db, form)
        else:
            raise OAuthError("unsupported_grant_type", "grant_type must be authorization_code or refresh_token.")
    except OAuthError as exc:
        # Commit what the failure decided (a replayed code or refresh token
        # revokes the connection); get_db would roll back on an exception.
        await db.commit()
        return _oauth_error(exc)
    return JSONResponse(out, headers=_NO_STORE)
