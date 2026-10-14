"""
Scan modes: quick, standard, deep.

Covers:
- GET /scans/modes and when deep is offered
- POST /scans with each mode, the legacy "safe" value, and refusals
- AIEngine.run(use_ai=False) makes no model call
- migration 0010 rewrites stored safe/aggressive rows
"""
from __future__ import annotations

import sqlite3
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from httpx import AsyncClient

from app.core.config import settings
from app.core.modes import MODES, get_mode, unavailable_reason
from app.core.plans import get_budget


async def _repo(db_session, workspace):
    from app.db.base import new_uuid
    from app.models.repo import Repo

    repo = Repo(
        id=new_uuid(), workspace_id=workspace.id, github_repo_id=hash(new_uuid()) % 10**8,
        full_name="test/modes", owner="test", name="modes",
        is_private=False, default_branch="main",
    )
    db_session.add(repo)
    await db_session.commit()
    return repo


@pytest.fixture
def ai_key(monkeypatch):
    monkeypatch.setattr(settings, "ai_default_provider", "anthropic")
    monkeypatch.setattr(settings, "anthropic_api_key", "sk-test")


def test_what_each_mode_runs():
    quick, standard, deep = MODES["quick"], MODES["standard"], MODES["deep"]
    assert (quick.sast, quick.history, quick.deployment, quick.ai) == (False,) * 4
    assert (standard.sast, standard.history, standard.deployment, standard.ai) == (
        True, True, True, False,
    )
    assert (deep.sast, deep.history, deep.deployment, deep.ai) == (True,) * 4


def test_legacy_and_unknown_modes_read_as_standard():
    assert get_mode("safe").name == "standard"
    assert get_mode("aggressive").name == "standard"
    assert get_mode(None).name == "standard"


def test_deep_needs_an_ai_provider(monkeypatch):
    monkeypatch.setattr(settings, "ai_default_provider", "openai")
    monkeypatch.setattr(settings, "openai_api_key", "")
    assert "AI provider" in unavailable_reason(MODES["deep"], get_budget("team"))
    assert unavailable_reason(MODES["standard"], get_budget("team")) is None


def test_deep_needs_an_ai_budget_unless_the_model_is_local(monkeypatch, ai_key):
    assert unavailable_reason(MODES["deep"], get_budget("team")) is None
    assert "free plan" in unavailable_reason(MODES["deep"], get_budget("free"))

    monkeypatch.setattr(settings, "ai_default_provider", "ollama")
    assert unavailable_reason(MODES["deep"], get_budget("free")) is None


@pytest.mark.asyncio
async def test_list_modes(client: AsyncClient, auth_headers, monkeypatch):
    monkeypatch.setattr(settings, "openai_api_key", "")
    monkeypatch.setattr(settings, "ai_default_provider", "openai")
    resp = await client.get("/api/v1/scans/modes", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    modes = {m["mode"]: m for m in resp.json()}
    assert list(modes) == ["quick", "standard", "deep"]
    assert modes["quick"]["available"] and modes["standard"]["available"]
    assert not modes["deep"]["available"]
    assert modes["deep"]["reason"]


@pytest.mark.asyncio
@pytest.mark.parametrize(("sent", "stored"), [
    (None, "standard"), ("quick", "quick"), ("standard", "standard"), ("safe", "standard"),
])
async def test_create_scan_stores_mode(
    client: AsyncClient, auth_headers, test_workspace, db_session, sent, stored
):
    repo = await _repo(db_session, test_workspace)
    body = {"repo_id": repo.id} | ({"mode": sent} if sent else {})
    with patch("app.workers.queue.enqueue_scan", new_callable=AsyncMock):
        resp = await client.post("/api/v1/scans", json=body, headers=auth_headers)
    assert resp.status_code == 202, resp.text
    assert resp.json()["mode"] == stored


@pytest.mark.asyncio
async def test_create_deep_scan(client: AsyncClient, auth_headers, test_workspace, db_session,
                                ai_key):
    repo = await _repo(db_session, test_workspace)
    with patch("app.workers.queue.enqueue_scan", new_callable=AsyncMock):
        resp = await client.post(
            "/api/v1/scans", json={"repo_id": repo.id, "mode": "deep"}, headers=auth_headers,
        )
    assert resp.status_code == 202, resp.text
    assert resp.json()["mode"] == "deep"


@pytest.mark.asyncio
async def test_deep_refused_on_a_plan_without_ai(
    client: AsyncClient, auth_headers, test_workspace, db_session, monkeypatch, ai_key
):
    monkeypatch.setattr(settings, "default_plan", "free")
    repo = await _repo(db_session, test_workspace)
    with patch("app.workers.queue.enqueue_scan", new_callable=AsyncMock) as enqueue:
        resp = await client.post(
            "/api/v1/scans", json={"repo_id": repo.id, "mode": "deep"}, headers=auth_headers,
        )
    assert resp.status_code == 402, resp.text
    enqueue.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["aggressive", "turbo"])
async def test_unknown_mode_refused(
    client: AsyncClient, auth_headers, test_workspace, db_session, mode
):
    repo = await _repo(db_session, test_workspace)
    with patch("app.workers.queue.enqueue_scan", new_callable=AsyncMock) as enqueue:
        resp = await client.post(
            "/api/v1/scans", json={"repo_id": repo.id, "mode": mode}, headers=auth_headers,
        )
    # "aggressive" is mapped to standard for stored rows only; a client asking
    # for it now is asking for something that does not exist yet.
    assert resp.status_code == 422, resp.text
    enqueue.assert_not_awaited()


@pytest.mark.asyncio
async def test_engine_without_ai_makes_no_model_call():
    from app.ai.engine import AIEngine
    from app.scanners.normalize import CanonicalFinding

    engine = AIEngine()
    engine._provider = MagicMock()
    findings = [CanonicalFinding(
        scanner="sast", category="sast", title="Weak hash",
        description="", severity="high", confidence=0.9, fingerprint="fp1",
    )]
    result = await engine.run(findings, repo_path=Path("."), use_ai=False)

    assert engine._provider.mock_calls == []
    assert result.breakdown.score > 0
    assert result.executive_summary is None and result.fix_plan is None
    assert result.usage == []


def test_0010_rewrites_old_modes(tmp_path: Path):
    from tests.test_migration import _alembic

    db = tmp_path / "modes.db"
    assert _alembic(db, "0009").returncode == 0
    conn = sqlite3.connect(str(db))
    conn.execute("INSERT INTO workspaces (id, name, slug, type, created_at, updated_at) "
                 "VALUES ('w1', 'W', 'w', 'personal', datetime('now'), datetime('now'))")
    conn.execute(
        "INSERT INTO repos (id, workspace_id, github_repo_id, full_name, owner, name, "
        "is_private, default_branch, is_active, created_at, updated_at) VALUES "
        "('r1', 'w1', 1, 'o/n', 'o', 'n', 0, 'main', 1, datetime('now'), datetime('now'))"
    )
    for i, mode in enumerate(["safe", "aggressive"]):
        conn.execute(
            "INSERT INTO scan_jobs (id, repo_id, status, mode, findings_count, critical_count, "
            "high_count, medium_count, low_count, info_count, created_at, updated_at) VALUES "
            f"('j{i}', 'r1', 'succeeded', '{mode}', 0, 0, 0, 0, 0, 0, "
            "datetime('now'), datetime('now'))"
        )
    conn.commit()
    conn.close()

    result = _alembic(db, "head")
    assert result.returncode == 0, f"{result.stdout}\n{result.stderr}"
    conn = sqlite3.connect(str(db))
    assert {r[0] for r in conn.execute("SELECT mode FROM scan_jobs")} == {"standard"}
    conn.close()
