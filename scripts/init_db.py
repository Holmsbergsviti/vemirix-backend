#!/usr/bin/env python
"""
Initialize database tables.

Usage:
    python scripts/init_db.py

Runs alembic upgrade head. Requires DATABASE_URL in environment or .env file.
"""
import asyncio
import subprocess
import sys
from pathlib import Path

# Ensure project root is on the path
sys.path.insert(0, str(Path(__file__).parent.parent))


def main():
    import os
    from dotenv import load_dotenv
    load_dotenv()

    print("Running: alembic upgrade head")
    result = subprocess.run(
        ["alembic", "upgrade", "head"],
        check=False,
    )
    if result.returncode != 0:
        print("ERROR: alembic upgrade failed.")
        sys.exit(result.returncode)
    print("Database initialized successfully.")


if __name__ == "__main__":
    main()
