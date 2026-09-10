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
