"""Domain ownership records.

Revision ID: 0004
Revises: 0003
Create Date: 2026-09-23

Network scanning needs a gate that code scanning does not. A repository is
authorised by GitHub; a hostname is authorised by nobody, because anyone can
type any hostname. Probing a host you do not own is a criminal offence in most
jurisdictions regardless of intent, so this table is the evidence that the
customer who asked for a scan actually controls the target.

Unique on (workspace_id, hostname): one record per host per workspace, so a
challenge is stable and re-verification updates rather than accumulates.
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0004"
down_revision: str | None = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "verified_domains",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "workspace_id", sa.String(36),
            sa.ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True,
        ),
        sa.Column("hostname", sa.String(253), nullable=False, index=True),
        sa.Column("token", sa.String(64), nullable=False),
        sa.Column("method", sa.Enum("dns_txt", "http_file", name="verification_method"),
                  nullable=True),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text, nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.UniqueConstraint("workspace_id", "hostname", name="uq_verified_domain"),
    )


def downgrade() -> None:
    op.drop_table("verified_domains")
    sa.Enum(name="verification_method").drop(op.get_bind(), checkfirst=True)
