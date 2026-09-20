"""Record which scoring formula produced each risk score.

Revision ID: 0002
Revises: 0001
Create Date: 2026-09-20

The risk score was recalibrated (app/ai/risk_score.py, SCORE_VERSION 2). The
old formula divided a weighted sum by a fixed ceiling of 40 and clipped, so any
repository with two criticals scored exactly 100; the new one maps through a
saturating curve and never clips.

Scores from the two formulas are not comparable, and nothing in the data said
which one produced a given row. A history chart drawn across the change would
have shown a cliff that looks like a security event and is not.

Existing rows keep NULL, which reads as "scored before versioning" -- that is
honest, where backfilling a 1 would assert something about rows we have not
recomputed. Nullable with no server default: only a scan run after this
migration sets it.
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0002"
down_revision: str | None = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("scan_jobs", sa.Column("score_version", sa.Integer, nullable=True))


def downgrade() -> None:
    op.drop_column("scan_jobs", "score_version")
