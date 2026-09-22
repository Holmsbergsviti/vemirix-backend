"""Encrypt GitHub OAuth tokens already stored in plaintext.

Revision ID: 0003
Revises: 0002
Create Date: 2026-09-21

`github_identities.access_token` held raw GitHub OAuth tokens. Those carry
`repo` scope, so the column was read access to every private repository every
connected user had linked -- recoverable from any database dump, backup or
replica. `app/models/user.py` now types the column `EncryptedText`, so new and
updated rows are ciphertext; this migration converts the ones already there.

Deliberate choices:

- **Rows are read and rewritten one at a time, not in a single UPDATE.** There
  is no SQL expression for Fernet, so the values have to come into Python.
- **Already-encrypted values are skipped**, so the migration is idempotent and
  safe to re-run after a partial failure.
- **An empty table needs no key.** That keeps `alembic upgrade head` working in
  CI and on a fresh deployment, where there is nothing to convert.
- **A non-empty table with no key fails the migration.** The alternative is
  leaving plaintext behind while reporting success, which is how a security fix
  turns into a false belief that it was applied.

The downgrade decrypts, restoring plaintext. It exists so the revision is
reversible, but running it puts live credentials back in the clear.
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0003"
down_revision: str | None = "0002"
branch_labels = None
depends_on = None

_TABLE = "github_identities"


def _rows(conn) -> list[tuple[str, str]]:
    result = conn.execute(sa.text(f"SELECT id, access_token FROM {_TABLE}"))
    return [(r[0], r[1]) for r in result if r[1]]


def upgrade() -> None:
    from app.core.crypto import PREFIX, encrypt, is_encrypted

    conn = op.get_bind()
    rows = _rows(conn)
    pending = [(rid, token) for rid, token in rows if not is_encrypted(token)]
    if not pending:
        return

    from app.core.crypto import is_configured

    if not is_configured():
        raise RuntimeError(
            f"{len(pending)} GitHub tokens are stored in plaintext and ENCRYPTION_KEYS is "
            "not set, so they cannot be encrypted. Set it and re-run; the migration is "
            "idempotent. Generate a key with: "
            'python3 -c "import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())"'
        )

    for row_id, token in pending:
        conn.execute(
            sa.text(f"UPDATE {_TABLE} SET access_token = :t WHERE id = :i"),
            {"t": encrypt(token), "i": row_id},
        )
    assert all(t.startswith(PREFIX) for _, t in _rows(conn)), "a token was left in plaintext"


def downgrade() -> None:
    from app.core.crypto import decrypt, is_encrypted

    conn = op.get_bind()
    for row_id, token in _rows(conn):
        if is_encrypted(token):
            conn.execute(
                sa.text(f"UPDATE {_TABLE} SET access_token = :t WHERE id = :i"),
                {"t": decrypt(token), "i": row_id},
            )
