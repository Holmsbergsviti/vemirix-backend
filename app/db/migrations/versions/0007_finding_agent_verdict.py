"""Record the AI triage agent's verdict on each finding.

Revision ID: 0007
Revises: 0006
Create Date: 2026-10-14

The triage agent confirms or dismisses static-analysis findings and reports
issues the scanners cannot see. Its verdict and reason are stored with the
finding so the UI can show them, and so a dismissal can be checked by a person
rather than silently hiding the finding.

The names match the fields the frontend already renders (`agent_verdict`,
`agent_rationale`). Nullable: findings the agent did not look at, and every
finding from before this change, leave them empty; `agent_reported` marks the
issues the agent found itself.
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0007"
down_revision: str | None = "0006"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("findings", sa.Column("agent_verdict", sa.String(20), nullable=True))
    op.add_column("findings", sa.Column("agent_rationale", sa.Text, nullable=True))
    op.add_column(
        "findings",
        sa.Column("agent_reported", sa.Boolean, nullable=False, server_default=sa.false()),
    )


def downgrade() -> None:
    op.drop_column("findings", "agent_reported")
    op.drop_column("findings", "agent_rationale")
    op.drop_column("findings", "agent_verdict")
