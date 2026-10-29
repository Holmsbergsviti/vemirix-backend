"""
User model.

Purpose:
- Represents a Vemirix user (core identity).
- Linked identities (GitHub/password) are handled via separate tables/models.
"""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.crypto import EncryptedText
from app.db.base import Base, TimestampMixin, new_uuid


class User(Base, TimestampMixin):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    email: Mapped[str | None] = mapped_column(String(320), unique=True, nullable=True, index=True)
    display_name: Mapped[str | None] = mapped_column(String(200), nullable=True)
    avatar_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    # "Sign out everywhere": session tokens issued before this are refused.
    tokens_valid_after: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # Relationships
    github_identity: Mapped[GitHubIdentity | None] = relationship(
        "GitHubIdentity", back_populates="user", uselist=False, cascade="all, delete-orphan"
    )
    password_identity: Mapped[PasswordIdentity | None] = relationship(
        "PasswordIdentity", back_populates="user", uselist=False, cascade="all, delete-orphan"
    )
    workspace_memberships: Mapped[list] = relationship(
        "WorkspaceMember", back_populates="user", cascade="all, delete-orphan"
    )

    def __repr__(self) -> str:
        return f"<User id={self.id} email={self.email}>"


class GitHubIdentity(Base, TimestampMixin):
    """Links a User to a GitHub account via OAuth."""

    __tablename__ = "github_identities"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    github_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    github_login: Mapped[str] = mapped_column(String(200), nullable=False)
    # Encrypted at rest. The column type does the work, so assigning a plain
    # token here still stores ciphertext -- see app/core/crypto.py for why
    # that is a type and not a helper you have to remember to call.
    access_token: Mapped[str] = mapped_column(EncryptedText, nullable=False)
    token_scope: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Set only when GitHub issues expiring user tokens (a GitHub App with
    # token expiration on, which is GitHub's default for new apps): the access
    # token then dies after eight hours and this pair is how it is renewed.
    # A classic OAuth app token never expires and leaves both empty.
    refresh_token: Mapped[str | None] = mapped_column(EncryptedText, nullable=True)
    token_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    user: Mapped[User] = relationship("User", back_populates="github_identity")


class PasswordIdentity(Base, TimestampMixin):
    """Links a User to email/password credentials."""

    __tablename__ = "password_identities"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, unique=True, index=True
    )
    hashed_password: Mapped[str] = mapped_column(String(256), nullable=False)

    user: Mapped[User] = relationship("User", back_populates="password_identity")
