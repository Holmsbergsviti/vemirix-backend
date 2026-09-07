"""
Database session management.

Purpose:
- Creates DB engine and session factory.
- Provides request-scoped session handling for FastAPI and worker tasks.
"""
from collections.abc import AsyncGenerator

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import settings


def _build_engine():
    """Create the async engine with dialect-appropriate options.

    SQLite (used in tests) does not accept the QueuePool tuning args
    (``pool_size`` / ``max_overflow``) nor a libpq-style ``ssl`` connect arg,
    so those are only applied for real Postgres deployments.
    """
    url = settings.database_url
    is_sqlite = url.startswith("sqlite")

    kwargs: dict = {"echo": settings.debug}
    if is_sqlite:
        # StaticPool keeps a single in-memory DB alive across connections.
        from sqlalchemy.pool import StaticPool

        kwargs["connect_args"] = {"check_same_thread": False}
        if ":memory:" in url:
            kwargs["poolclass"] = StaticPool
    else:
        kwargs["pool_pre_ping"] = True
        kwargs["pool_size"] = 10
        kwargs["max_overflow"] = 20
        if "supabase" in url or "ssl=require" in url:
            kwargs["connect_args"] = {"ssl": "require"}

    return create_async_engine(url, **kwargs)


engine = _build_engine()

AsyncSessionLocal = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autocommit=False,
    autoflush=False,
)


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """FastAPI dependency that yields a DB session per request."""
    async with AsyncSessionLocal() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()
