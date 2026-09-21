"""
Migration ↔ model drift test.

Runs the real Alembic migration against a throwaway SQLite database and asserts
that every table and column defined by the ORM models exists in the migrated
schema. This is what keeps `alembic upgrade head` deployable — the previous
initial migration had drifted badly from the models.
"""
from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from app.db.base import Base

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _migrated_sqlite_columns(db_path: Path) -> dict[str, set[str]]:
    env = dict(os.environ)
    env["DATABASE_URL"] = f"sqlite+aiosqlite:///{db_path}"
    env["APP_ENV"] = "development"
    result = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=str(PROJECT_ROOT),
        env=env,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, f"alembic upgrade failed:\n{result.stdout}\n{result.stderr}"

    conn = sqlite3.connect(str(db_path))
    try:
        tables = {
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        cols: dict[str, set[str]] = {}
        for table in tables:
            info = conn.execute(f"PRAGMA table_info('{table}')").fetchall()
            cols[table] = {row[1] for row in info}
        return cols
    finally:
        conn.close()


@pytest.mark.asyncio
async def test_migration_matches_models(tmp_path: Path):
    db_path = tmp_path / "migration_check.db"
    migrated = _migrated_sqlite_columns(db_path)

    for table_name, table in Base.metadata.tables.items():
        assert table_name in migrated, f"Table '{table_name}' missing from migration"
        model_cols = {c.name for c in table.columns}
        migrated_cols = migrated[table_name]
        assert model_cols == migrated_cols, (
            f"Column mismatch for '{table_name}':\n"
            f"  only in models:    {sorted(model_cols - migrated_cols)}\n"
            f"  only in migration: {sorted(migrated_cols - model_cols)}"
        )


def _alembic(db_path: Path, target: str, env_extra: dict[str, str] | None = None):
    env = dict(os.environ)
    env["DATABASE_URL"] = f"sqlite+aiosqlite:///{db_path}"
    env["APP_ENV"] = "development"
    env.update(env_extra or {})
    return subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", target],
        cwd=str(PROJECT_ROOT), env=env, capture_output=True, text=True,
    )


def test_0003_encrypts_tokens_already_stored_in_plaintext(tmp_path: Path):
    """
    The migration has to convert rows that already exist, not just change the
    column type for new ones. A security fix that reports success while leaving
    the old rows in the clear is worse than no fix, because it ends the
    conversation about whether it was applied.
    """
    from cryptography.fernet import Fernet

    db = tmp_path / "m.db"
    token = "ghp_7Bn2QwE9rT4yU6iO1pA3sD5fG8hJ0kL2zX4c"

    # Schema as it stood before encryption, with a plaintext token in it.
    assert _alembic(db, "0002").returncode == 0
    conn = sqlite3.connect(str(db))
    conn.execute("INSERT INTO users (id, email, is_active, created_at, updated_at) "
                 "VALUES ('u1', 'a@example.com', 1, datetime('now'), datetime('now'))")
    conn.execute(
        "INSERT INTO github_identities "
        "(id, user_id, github_id, github_login, access_token, created_at, updated_at) "
        "VALUES ('g1', 'u1', '42', 'octocat', ?, datetime('now'), datetime('now'))",
        (token,),
    )
    conn.commit()
    assert conn.execute("SELECT access_token FROM github_identities").fetchone()[0] == token
    conn.close()

    key = Fernet.generate_key().decode()
    result = _alembic(db, "head", {"ENCRYPTION_KEYS": key})
    assert result.returncode == 0, f"{result.stdout}\n{result.stderr}"

    conn = sqlite3.connect(str(db))
    stored = conn.execute("SELECT access_token FROM github_identities").fetchone()[0]
    conn.close()

    assert stored != token
    assert token not in stored
    assert stored.startswith("enc:v1:")
    assert Fernet(key.encode()).decrypt(stored[len("enc:v1:"):].encode()).decode() == token


def test_0003_refuses_to_report_success_while_leaving_plaintext(tmp_path: Path):
    """With rows to convert and no key, the migration must fail, not skip."""
    db = tmp_path / "n.db"
    assert _alembic(db, "0002").returncode == 0
    conn = sqlite3.connect(str(db))
    conn.execute("INSERT INTO users (id, email, is_active, created_at, updated_at) "
                 "VALUES ('u1', 'a@example.com', 1, datetime('now'), datetime('now'))")
    conn.execute(
        "INSERT INTO github_identities "
        "(id, user_id, github_id, github_login, access_token, created_at, updated_at) "
        "VALUES ('g1', 'u1', '42', 'octocat', 'ghp_plain', datetime('now'), datetime('now'))"
    )
    conn.commit()
    conn.close()

    env = {"ENCRYPTION_KEYS": ""}
    result = _alembic(db, "head", env)
    assert result.returncode != 0
    assert "plaintext" in (result.stdout + result.stderr).lower()


def test_0003_needs_no_key_on_an_empty_database(tmp_path: Path):
    """A fresh deployment and CI must both be able to reach head."""
    db = tmp_path / "e.db"
    assert _alembic(db, "head", {"ENCRYPTION_KEYS": ""}).returncode == 0
