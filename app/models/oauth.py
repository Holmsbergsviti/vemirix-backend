"""
OAuth models for the MCP server.

Purpose:
- Let an MCP client (claude.ai and Claude Desktop connectors, Cursor, ...)
  connect with a sign-in and a consent screen instead of a pasted API key.

A consent creates an ordinary ApiKey row (with `oauth_client_id` set) that
carries the person, the workspace and the scopes. Access and refresh tokens
point at that key. So a connection is listed, limited and revoked exactly like
a key, every API-key rule applies to it unchanged, and revoking it in the app
ends the connection at once.

- OAuthClient: a client registered through Dynamic Client Registration
  (RFC 7591). Public clients only: there is no client secret; PKCE protects
  the code.
- OAuthCode: a one-time authorization code, ten minutes, bound to the client,
  the redirect URI and a PKCE challenge.
- OAuthToken: an access token (one hour) or a refresh token (rotated on every
  use). Only SHA-256 hashes are stored, as for keys.
"""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TimestampMixin


class OAuthClient(Base, TimestampMixin):
    __tablename__ = "oauth_clients"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    client_name: Mapped[str] = mapped_column(String(200), nullable=False)
    # JSON list of exact redirect URIs.
    redirect_uris: Mapped[str] = mapped_column(Text, nullable=False)
    client_uri: Mapped[str | None] = mapped_column(String(500), nullable=True)


class OAuthCode(Base, TimestampMixin):
    __tablename__ = "oauth_codes"

    code_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    client_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("oauth_clients.id", ondelete="CASCADE"), nullable=False
    )
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    workspace_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    scopes: Mapped[str] = mapped_column(String(100), nullable=False)
    redirect_uri: Mapped[str] = mapped_column(Text, nullable=False)
    code_challenge: Mapped[str] = mapped_column(String(128), nullable=False)
    resource: Mapped[str | None] = mapped_column(Text, nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # The connection the code was exchanged for, revoked if the code is replayed.
    api_key_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("api_keys.id", ondelete="SET NULL"), nullable=True
    )


class OAuthTokenKind:
    ACCESS = "access"
    REFRESH = "refresh"


class OAuthToken(Base, TimestampMixin):
    __tablename__ = "oauth_tokens"

    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    api_key_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("api_keys.id", ondelete="CASCADE"), nullable=False, index=True
    )
    client_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("oauth_clients.id", ondelete="CASCADE"), nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
