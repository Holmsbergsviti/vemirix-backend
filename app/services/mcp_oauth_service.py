"""
OAuth 2.1 authorization server for the MCP server.

Purpose:
- What the MCP authorization spec asks of a server, so connectors (claude.ai,
  Claude Desktop, Cursor...) can connect with a sign-in instead of a pasted key:
  protected-resource metadata (RFC 9728), authorization-server metadata
  (RFC 8414), Dynamic Client Registration (RFC 7591), the authorization code
  grant with PKCE S256 (required), refresh tokens rotated on use, and
  resource indicators (RFC 8707).

The flow:
1. The client registers (POST /oauth/register) and sends the person to
   GET /oauth/authorize. That checks the client and redirect URI, then sends
   the browser to the Vemirix app's consent page with a signed request.
2. The person, signed in to the app, picks a workspace and scopes and allows
   it. The app calls `approve` with their session; it mints a one-time code.
3. The client exchanges the code and its PKCE verifier at POST /oauth/token.
   That creates the connection's ApiKey row and returns tokens pointing at it.

Everything after step 3 is the API-key path: `api_key_service.authenticate`
accepts an access token in place of a key and yields the same AgentPrincipal.
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode, urlsplit

import jwt
from jwt import PyJWTError as JWTError
from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.errors import NotFoundError, ValidationError
from app.core.logging import get_logger
from app.db.base import new_uuid
from app.models.api_key import ApiKey, ApiKeyScope
from app.models.oauth import OAuthClient, OAuthCode, OAuthToken, OAuthTokenKind
from app.services import activity_service
from app.services.api_key_service import (
    DISPLAY_PREFIX_LEN,
    _hash,
    _require_member,
    normalize_scopes,
)

logger = get_logger(__name__)

ACCESS_TOKEN_PREFIX = "vmo_"
REFRESH_TOKEN_PREFIX = "vmr_"
CLIENT_ID_PREFIX = "vmc_"
ACCESS_TTL = timedelta(hours=1)
REFRESH_TTL = timedelta(days=90)
CODE_TTL = timedelta(minutes=10)
CONSENT_TTL = timedelta(minutes=10)
DEFAULT_SCOPES = ("read", "scan")
MAX_REDIRECT_URIS = 10
_CONSENT_TOKEN_TYPE = "mcp_consent"

# Schemes a redirect may not use, whatever a client registers.
_FORBIDDEN_SCHEMES = {"javascript", "data", "file", "vbscript", "about", "blob", "ftp", "ws", "wss"}
_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "[::1]", "::1"}


class OAuthError(Exception):
    """An error answered in the RFC 6749 shape: {"error", "error_description"}."""

    def __init__(self, error: str, description: str, status: int = 400) -> None:
        self.error = error
        self.description = description
        self.status = status
        super().__init__(description)


# ── URLs and metadata ──────────────────────────────────────────────────────


def issuer() -> str:
    return settings.app_base_url.rstrip("/")


def resource_url() -> str:
    """The MCP server's canonical URI: what a client names in `resource`."""
    return f"{issuer()}/mcp"


def resource_metadata_url() -> str:
    return f"{issuer()}/.well-known/oauth-protected-resource/mcp"


def protected_resource_metadata() -> dict:
    return {
        "resource": resource_url(),
        "authorization_servers": [issuer()],
        "scopes_supported": list(ApiKeyScope.ALL),
        "bearer_methods_supported": ["header"],
        "resource_name": "Vemirix",
        "resource_documentation": f"{settings.frontend_url.rstrip('/')}/app/agent",
    }


def authorization_server_metadata() -> dict:
    base = issuer()
    return {
        "issuer": base,
        "authorization_endpoint": f"{base}/oauth/authorize",
        "token_endpoint": f"{base}/oauth/token",
        "registration_endpoint": f"{base}/oauth/register",
        "scopes_supported": list(ApiKeyScope.ALL),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": ["none"],
        "code_challenge_methods_supported": ["S256"],
        "service_documentation": f"{settings.frontend_url.rstrip('/')}/app/agent",
    }


def _resource_ok(resource: str | None) -> bool:
    if not resource:
        return True
    r = resource.rstrip("/")
    return r in (resource_url(), issuer())


# ── Client registration ────────────────────────────────────────────────────


def _check_redirect_uri(uri: str) -> None:
    """https anywhere, http only on loopback (RFC 8252), or an app's own scheme."""
    if not isinstance(uri, str) or not uri or len(uri) > 500:
        raise OAuthError("invalid_redirect_uri", "Each redirect URI must be a string of at most 500 characters.")
    parts = urlsplit(uri)
    scheme = parts.scheme.lower()
    if parts.fragment or "#" in uri:
        raise OAuthError("invalid_redirect_uri", "A redirect URI must not have a fragment.")
    if not scheme or scheme in _FORBIDDEN_SCHEMES:
        raise OAuthError("invalid_redirect_uri", f"Redirect URI scheme not allowed: {uri}")
    if scheme == "https":
        if not parts.hostname:
            raise OAuthError("invalid_redirect_uri", f"Redirect URI has no host: {uri}")
        return
    if scheme == "http":
        if (parts.hostname or "").lower() not in _LOOPBACK_HOSTS:
            raise OAuthError("invalid_redirect_uri", "http redirect URIs are only allowed for localhost.")
        return
    # A native app's private-use scheme (cursor://, vscode://, com.example.app:/).


async def register_client(db: AsyncSession, body: dict) -> dict:
    if not isinstance(body, dict):
        raise OAuthError("invalid_client_metadata", "The body must be a JSON object.")
    uris = body.get("redirect_uris")
    if not isinstance(uris, list) or not uris or len(uris) > MAX_REDIRECT_URIS:
        raise OAuthError("invalid_redirect_uri", f"Give 1 to {MAX_REDIRECT_URIS} redirect_uris.")
    for uri in uris:
        _check_redirect_uri(uri)
    auth_method = body.get("token_endpoint_auth_method", "none")
    if auth_method != "none":
        raise OAuthError(
            "invalid_client_metadata",
            "Only public clients are supported (token_endpoint_auth_method 'none', with PKCE).",
        )
    grants = body.get("grant_types") or ["authorization_code", "refresh_token"]
    if not isinstance(grants, list) or not set(grants) <= {"authorization_code", "refresh_token"}:
        raise OAuthError("invalid_client_metadata", "grant_types may only be authorization_code and refresh_token.")
    name = body.get("client_name")
    name = name.strip()[:200] if isinstance(name, str) and name.strip() else "MCP client"
    client_uri = body.get("client_uri") if isinstance(body.get("client_uri"), str) else None

    client = OAuthClient(
        id=CLIENT_ID_PREFIX + secrets.token_urlsafe(18),
        client_name=name,
        redirect_uris=json.dumps(uris),
        client_uri=(client_uri or None) and client_uri[:500],
    )
    db.add(client)
    await db.flush()
    logger.info("OAuth client registered", client_id=client.id, client_name=name)
    return {
        "client_id": client.id,
        "client_id_issued_at": int(datetime.now(UTC).timestamp()),
        "client_name": name,
        "redirect_uris": uris,
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
        **({"client_uri": client.client_uri} if client.client_uri else {}),
    }


async def _client(db: AsyncSession, client_id: str | None) -> OAuthClient | None:
    if not client_id or not isinstance(client_id, str):
        return None
    return await db.get(OAuthClient, client_id)


def _redirect(uri: str, params: dict) -> str:
    sep = "&" if urlsplit(uri).query else "?"
    return f"{uri}{sep}{urlencode({k: v for k, v in params.items() if v is not None})}"


# ── Authorization ──────────────────────────────────────────────────────────


@dataclass
class AuthorizeResult:
    # Exactly one is set: send the browser here, or show this error (the
    # client or redirect URI could not be trusted, so redirecting is unsafe).
    redirect_to: str | None = None
    error: OAuthError | None = None


def _requested_scopes(scope: str | None) -> list[str]:
    if not scope:
        return list(DEFAULT_SCOPES)
    wanted = [s for s in scope.split() if s]
    unknown = [s for s in wanted if s not in ApiKeyScope.ALL]
    if unknown:
        raise OAuthError("invalid_scope", f"Unknown scope: {' '.join(unknown)}.")
    return wanted or list(DEFAULT_SCOPES)


async def authorize(db: AsyncSession, params: dict[str, str]) -> AuthorizeResult:
    client = await _client(db, params.get("client_id"))
    if client is None:
        return AuthorizeResult(error=OAuthError("invalid_client", "Unknown client_id. Register the client first."))
    redirect_uri = params.get("redirect_uri")
    registered = json.loads(client.redirect_uris)
    if redirect_uri is None and len(registered) == 1:
        redirect_uri = registered[0]
    if redirect_uri not in registered:
        return AuthorizeResult(error=OAuthError("invalid_request", "redirect_uri does not match a registered one."))

    state = params.get("state")

    def fail(error: str, description: str) -> AuthorizeResult:
        return AuthorizeResult(redirect_to=_redirect(redirect_uri, {
            "error": error, "error_description": description, "state": state, "iss": issuer(),
        }))

    if params.get("response_type") != "code":
        return fail("unsupported_response_type", "Only response_type=code is supported.")
    challenge = params.get("code_challenge")
    if not challenge or params.get("code_challenge_method") != "S256":
        return fail("invalid_request", "PKCE is required: send code_challenge with code_challenge_method=S256.")
    if not 43 <= len(challenge) <= 128:
        return fail("invalid_request", "code_challenge must be 43 to 128 characters.")
    if not _resource_ok(params.get("resource")):
        return fail("invalid_target", f"Unknown resource. This server is {resource_url()}.")
    try:
        scopes = _requested_scopes(params.get("scope"))
    except OAuthError as exc:
        return fail(exc.error, exc.description)

    request = jwt.encode({
        "type": _CONSENT_TOKEN_TYPE,
        "client_id": client.id,
        "redirect_uri": redirect_uri,
        "state": state,
        "code_challenge": challenge,
        "scope": " ".join(scopes),
        "resource": params.get("resource"),
        "exp": datetime.now(UTC) + CONSENT_TTL,
    }, settings.app_secret_key, algorithm=settings.jwt_algorithm)
    consent = f"{settings.frontend_url.rstrip('/')}/app/connect?{urlencode({'request': request})}"
    return AuthorizeResult(redirect_to=consent)


def _consent_claims(request: str) -> dict:
    try:
        claims = jwt.decode(request, settings.app_secret_key, algorithms=[settings.jwt_algorithm])
    except JWTError:
        raise ValidationError("This connection request has expired. Start again from your app.") from None
    if claims.get("type") != _CONSENT_TOKEN_TYPE:
        raise ValidationError("This is not a connection request.")
    return claims


@dataclass
class ConsentPreview:
    client_id: str
    client_name: str
    client_uri: str | None
    redirect_uri: str
    redirect_host: str
    scopes: list[str]


async def preview(db: AsyncSession, request: str) -> ConsentPreview:
    claims = _consent_claims(request)
    client = await _client(db, claims["client_id"])
    if client is None:
        raise NotFoundError("This app is no longer registered. Start again from your app.")
    parts = urlsplit(claims["redirect_uri"])
    return ConsentPreview(
        client_id=client.id, client_name=client.client_name, client_uri=client.client_uri,
        redirect_uri=claims["redirect_uri"],
        redirect_host=parts.netloc or f"{parts.scheme}:",
        scopes=claims["scope"].split(),
    )


async def decide(
    db: AsyncSession, request: str, user_id: str, approve: bool,
    workspace_id: str | None = None, scopes: list[str] | None = None,
) -> str:
    """The person's answer, as the URL to send their browser to."""
    claims = _consent_claims(request)
    client = await _client(db, claims["client_id"])
    if client is None:
        raise NotFoundError("This app is no longer registered. Start again from your app.")
    base = {"state": claims.get("state"), "iss": issuer()}
    if not approve:
        return _redirect(claims["redirect_uri"], {
            "error": "access_denied", "error_description": "The person declined.", **base,
        })
    if not workspace_id:
        raise ValidationError("Pick a workspace.")
    await _require_member(db, workspace_id, user_id)
    # The person may narrow what the client asked for, never widen it: the
    # client's request is what its user saw when they started.
    requested = set(claims["scope"].split())
    chosen = set(scopes) if scopes is not None else requested
    if not chosen <= requested:
        raise ValidationError("You can only grant scopes the app asked for.")
    scope_str = normalize_scopes(sorted(chosen))

    code = secrets.token_urlsafe(32)
    db.add(OAuthCode(
        code_hash=_hash(code), client_id=client.id, user_id=user_id, workspace_id=workspace_id,
        scopes=scope_str, redirect_uri=claims["redirect_uri"], code_challenge=claims["code_challenge"],
        resource=claims.get("resource"), expires_at=datetime.now(UTC) + CODE_TTL,
    ))
    await db.flush()
    logger.info("OAuth consent given", client_id=client.id, user_id=user_id, workspace_id=workspace_id)
    return _redirect(claims["redirect_uri"], {"code": code, **base})


# ── Tokens ─────────────────────────────────────────────────────────────────


def _utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _pkce_ok(verifier: str, challenge: str) -> bool:
    if not 43 <= len(verifier) <= 128:
        return False
    digest = hashlib.sha256(verifier.encode("ascii", errors="ignore")).digest()
    expected = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    return secrets.compare_digest(expected, challenge)


async def _issue(db: AsyncSession, key: ApiKey, client_id: str) -> dict:
    access = ACCESS_TOKEN_PREFIX + secrets.token_urlsafe(32)
    refresh = REFRESH_TOKEN_PREFIX + secrets.token_urlsafe(32)
    now = datetime.now(UTC)
    db.add(OAuthToken(token_hash=_hash(access), kind=OAuthTokenKind.ACCESS, api_key_id=key.id,
                      client_id=client_id, expires_at=now + ACCESS_TTL))
    db.add(OAuthToken(token_hash=_hash(refresh), kind=OAuthTokenKind.REFRESH, api_key_id=key.id,
                      client_id=client_id, expires_at=now + REFRESH_TTL))
    await db.flush()
    return {
        "access_token": access,
        "token_type": "Bearer",
        "expires_in": int(ACCESS_TTL.total_seconds()),
        "refresh_token": refresh,
        "scope": key.scopes,
    }


async def _revoke_key(db: AsyncSession, key: ApiKey) -> None:
    now = datetime.now(UTC)
    if key.revoked_at is None:
        key.revoked_at = now
    await db.execute(
        update(OAuthToken).where(OAuthToken.api_key_id == key.id, OAuthToken.revoked_at.is_(None))
        .values(revoked_at=now)
    )


async def exchange_code(db: AsyncSession, form: dict[str, str]) -> dict:
    client = await _client(db, form.get("client_id"))
    if client is None:
        raise OAuthError("invalid_client", "Unknown client_id.", status=401)
    code = form.get("code") or ""
    row = await db.get(OAuthCode, _hash(code)) if code else None
    now = datetime.now(UTC)
    if row is None or row.client_id != client.id or _utc(row.expires_at) <= now:
        raise OAuthError("invalid_grant", "The code is invalid or has expired.")
    if row.used_at is not None:
        # A replayed code: whoever has it may be an attacker. Kill what the
        # first exchange produced (RFC 6749 4.1.2).
        issued = await db.get(ApiKey, row.api_key_id) if row.api_key_id else None
        if issued is not None:
            await _revoke_key(db, issued)
        raise OAuthError("invalid_grant", "The code was already used.")
    if form.get("redirect_uri", row.redirect_uri) != row.redirect_uri:
        raise OAuthError("invalid_grant", "redirect_uri does not match the authorization request.")
    if not _pkce_ok(form.get("code_verifier") or "", row.code_challenge):
        raise OAuthError("invalid_grant", "PKCE verification failed.")
    if form.get("resource") and not _resource_ok(form["resource"]):
        raise OAuthError("invalid_target", f"Unknown resource. This server is {resource_url()}.")
    row.used_at = now

    # One live connection per person, workspace and client: reconnecting
    # replaces the old one instead of piling up keys.
    old = (await db.execute(
        select(ApiKey).where(ApiKey.oauth_client_id == client.id, ApiKey.user_id == row.user_id,
                             ApiKey.workspace_id == row.workspace_id, ApiKey.revoked_at.is_(None))
    )).scalars().all()
    for key in old:
        await _revoke_key(db, key)

    secret = ACCESS_TOKEN_PREFIX + secrets.token_urlsafe(32)  # never shown; keys need a hash
    key = ApiKey(
        id=new_uuid(), user_id=row.user_id, workspace_id=row.workspace_id,
        name=client.client_name[:100], prefix=(ACCESS_TOKEN_PREFIX + "oauth")[:DISPLAY_PREFIX_LEN],
        key_hash=_hash(secret), scopes=row.scopes, expires_at=None, oauth_client_id=client.id,
    )
    db.add(key)
    await db.flush()
    row.api_key_id = key.id
    await activity_service.record_by_id(
        db, row.workspace_id, "api_key.created", row.user_id, target_type="api_key",
        target_id=key.id, target_name=key.name, details={"connector": True, "scopes": row.scopes},
    )
    logger.info("OAuth connection created", key_id=key.id, client_id=client.id, workspace_id=row.workspace_id)
    return await _issue(db, key, client.id)


async def refresh(db: AsyncSession, form: dict[str, str]) -> dict:
    client = await _client(db, form.get("client_id"))
    if client is None:
        raise OAuthError("invalid_client", "Unknown client_id.", status=401)
    raw = form.get("refresh_token") or ""
    row = await db.get(OAuthToken, _hash(raw)) if raw.startswith(REFRESH_TOKEN_PREFIX) else None
    if row is None or row.kind != OAuthTokenKind.REFRESH or row.client_id != client.id:
        raise OAuthError("invalid_grant", "The refresh token is invalid.")
    key = await db.get(ApiKey, row.api_key_id)
    now = datetime.now(UTC)
    if key is None or key.revoked_at is not None:
        raise OAuthError("invalid_grant", "This connection was revoked. Connect again.")
    if row.revoked_at is not None:
        # Rotation means a refresh token is good once. Seeing one again means
        # two parties hold it; end the connection (OAuth 2.1, 4.3.1).
        await _revoke_key(db, key)
        logger.warning("OAuth refresh token reused; connection revoked", key_id=key.id)
        raise OAuthError("invalid_grant", "The refresh token was already used. Connect again.")
    if _utc(row.expires_at) <= now:
        raise OAuthError("invalid_grant", "The refresh token has expired. Connect again.")
    if form.get("scope") and set(form["scope"].split()) - key.scope_set:
        raise OAuthError("invalid_scope", "A refresh cannot add scopes.")
    row.revoked_at = now
    return await _issue(db, key, client.id)


async def key_for_access_token(db: AsyncSession, raw: str) -> ApiKey | None:
    """The connection's key for a live access token, else None."""
    row = await db.get(OAuthToken, _hash(raw))
    if (
        row is None or row.kind != OAuthTokenKind.ACCESS or row.revoked_at is not None
        or _utc(row.expires_at) <= datetime.now(UTC)
    ):
        return None
    return await db.get(ApiKey, row.api_key_id)


async def purge_expired(db: AsyncSession) -> int:
    """Drop expired codes and tokens. Keys stay: they record what started scans."""
    now = datetime.now(UTC)
    a = await db.execute(delete(OAuthCode).where(OAuthCode.expires_at < now))
    b = await db.execute(delete(OAuthToken).where(OAuthToken.expires_at < now))
    return (a.rowcount or 0) + (b.rowcount or 0)
