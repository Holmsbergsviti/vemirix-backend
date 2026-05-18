"""
Pytest fixtures for Vemirix tests.

Provides:
- In-memory SQLite test database
- Async test client
- Seeded test user, workspace, repo
"""
from __future__ import annotations

import asyncio
import uuid
from typing import AsyncGenerator

import pytest
import pytest_asyncio
from httpx import AsyncClient, ASGITransport
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.db.base import Base
from app.db.session import get_db
from app.main import app
from app.models.user import PasswordIdentity, User
from app.models.workspace import Workspace, WorkspaceMember

TEST_DB_URL = "sqlite+aiosqlite:///:memory:"

test_engine = create_async_engine(TEST_DB_URL, echo=False)
TestSessionLocal = async_sessionmaker(test_engine, expire_on_commit=False)


@pytest.fixture(scope="session")
def event_loop():
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()


@pytest_asyncio.fixture(scope="session", autouse=True)
async def create_tables():
    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield
    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)


@pytest_asyncio.fixture
async def db_session() -> AsyncGenerator[AsyncSession, None]:
    async with TestSessionLocal() as session:
        yield session


@pytest_asyncio.fixture
async def client(db_session: AsyncSession) -> AsyncGenerator[AsyncClient, None]:
    async def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.pop(get_db, None)


@pytest_asyncio.fixture
async def test_user(db_session: AsyncSession) -> User:
    from app.core.security import hash_password

    user_id = str(uuid.uuid4())
    user = User(
        id=user_id,
        email=f"test-{user_id[:8]}@example.com",
        display_name="Test User",
        is_active=True,
    )
    db_session.add(user)
    pwd = PasswordIdentity(user_id=user_id, hashed_password=hash_password("TestPass1!"))
    db_session.add(pwd)
    await db_session.commit()
    await db_session.refresh(user)
    return user


@pytest_asyncio.fixture
async def test_workspace(db_session: AsyncSession, test_user: User) -> Workspace:
    ws_id = str(uuid.uuid4())
    ws = Workspace(
        id=ws_id,
        name="Test Workspace",
        slug=f"test-ws-{ws_id[:6]}",
        owner_id=test_user.id,
    )
    db_session.add(ws)
    member = WorkspaceMember(workspace_id=ws_id, user_id=test_user.id, role="owner")
    db_session.add(member)
    await db_session.commit()
    await db_session.refresh(ws)
    return ws


@pytest_asyncio.fixture
async def auth_headers(client: AsyncClient, test_user: User) -> dict[str, str]:
    """Returns Authorization header dict for the test user."""
    resp = await client.post(
        "/api/v1/auth/login",
        json={"email": test_user.email, "password": "TestPass1!"},
    )
    assert resp.status_code == 200, resp.text
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}
