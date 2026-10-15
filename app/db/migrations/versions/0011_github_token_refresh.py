"""Keep GitHub's refresh token so expiring user tokens can be renewed.

Revision ID: 0011
Revises: 0010
Create Date: 2026-10-14

A GitHub App with token expiration on (GitHub's default) issues user access
tokens that die after eight hours, plus a refresh token. Only the access token
was stored, so eight hours after signing in every GitHub call failed and the
dashboard told a signed-in user to sign in again.

Both columns are nullable: classic OAuth app tokens do not expire and leave
them empty, as do rows written before this revision (those renew on the next
GitHub sign-in).
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0011"
down_revision: str | None = "0010"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("github_identities", sa.Column("refresh_token", sa.Text(), nullable=True))
    op.add_column(
        "github_identities",
        sa.Column("token_expires_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("github_identities", "token_expires_at")
    op.drop_column("github_identities", "refresh_token")
