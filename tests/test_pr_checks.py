"""Automatic pull request checks: GitHub App auth, webhooks, check run results."""
from __future__ import annotations

import hashlib
import hmac
import json
import subprocess
import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from httpx import AsyncClient
from sqlalchemy import select

from app.core.config import settings
from app.db.base import new_uuid
from app.models.repo import Repo
from app.models.scan_job import ScanJob, ScanStatus
from app.models.user import GitHubIdentity
from app.services import github_app, pr_check_service
from app.services.pr_check_service import build_check_result

SECRET = "whsec-test"


@pytest.fixture
def app_on(monkeypatch):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()
    monkeypatch.setattr(settings, "github_app_id", "12345")
    monkeypatch.setattr(settings, "github_app_slug", "vemirix-test")
    monkeypatch.setattr(settings, "github_app_private_key", pem.replace("\n", "\\n"))
    monkeypatch.setattr(settings, "github_app_webhook_secret", SECRET)
    return key


@pytest.fixture
def fake_app():
    """GitHubApp with every network call replaced."""
    with patch.object(github_app.GitHubApp, "create_check_run", AsyncMock(return_value=987654321012)) as create, \
         patch.object(github_app.GitHubApp, "update_check_run", AsyncMock()) as update, \
         patch.object(github_app.GitHubApp, "repo_installation", AsyncMock(return_value=77)) as inst, \
         patch("app.workers.queue.enqueue_scan", AsyncMock()) as enqueue:
        yield SimpleNamespace(create=create, update=update, installation=inst, enqueue=enqueue)


def _sign(body: bytes) -> str:
    return "sha256=" + hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()


async def _repo(db, workspace, user_id=None, pr_checks="high", installation=77) -> Repo:
    repo = Repo(
        id=new_uuid(), workspace_id=workspace.id, github_repo_id=int(uuid.uuid4().int % 10**9),
        full_name="acme/shop", owner="acme", name="shop", is_private=True, default_branch="main",
        pr_checks=pr_checks, pr_checks_by=user_id, github_installation_id=installation,
    )
    db.add(repo)
    await db.commit()
    return repo


def _pr_event(repo: Repo, number=7, sha="a" * 40, action="opened", installation=77) -> dict:
    return {
        "action": action,
        "installation": {"id": installation},
        "repository": {"id": repo.github_repo_id, "full_name": repo.full_name},
        "pull_request": {
            "number": number, "state": "open",
            "head": {"sha": sha, "ref": "feature/cart"},
            "base": {"ref": "main"},
        },
    }


async def _post(client: AsyncClient, event: str, payload: dict, signature: str | None = None):
    body = json.dumps(payload).encode()
    return await client.post(
        "/api/v1/github/webhook", content=body,
        headers={
            "X-GitHub-Event": event, "Content-Type": "application/json",
            "X-Hub-Signature-256": signature if signature is not None else _sign(body),
        },
    )


# ── App auth ───────────────────────────────────────────────────────────────


def test_signature_check(app_on):
    body = b'{"a":1}'
    assert github_app.verify_signature(body, _sign(body))
    assert not github_app.verify_signature(body + b" ", _sign(body))
    assert not github_app.verify_signature(body, None)
    assert not github_app.verify_signature(body, _sign(body).removeprefix("sha256="))


def test_app_jwt_is_rs256_and_short(app_on):
    token = github_app.app_jwt(now=1_000_000)
    claims = jwt.decode(
        token, app_on.public_key(), algorithms=["RS256"], options={"verify_exp": False},
    )
    assert claims["iss"] == "12345"
    assert claims["exp"] - claims["iat"] <= 600


# ── Webhook endpoint ───────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_webhook_404_when_not_set_up(client: AsyncClient, monkeypatch):
    monkeypatch.setattr(settings, "github_app_webhook_secret", "")
    assert (await _post(client, "ping", {})).status_code == 404


@pytest.mark.asyncio
async def test_webhook_rejects_bad_signature(client: AsyncClient, app_on):
    resp = await _post(client, "ping", {}, signature="sha256=" + "0" * 64)
    assert resp.status_code == 401
    assert (await _post(client, "ping", {"zen": "x"})).json()["result"] == "pong"


@pytest.mark.asyncio
async def test_pull_request_queues_scan_and_check(
    client: AsyncClient, app_on, fake_app, db_session, test_workspace, test_user
):
    repo = await _repo(db_session, test_workspace, test_user.id)
    resp = await _post(client, "pull_request", _pr_event(repo))
    assert resp.status_code == 202, resp.text
    assert resp.json()["result"].startswith("PR check queued")

    job = await db_session.scalar(select(ScanJob).where(ScanJob.repo_id == repo.id))
    assert job.mode == "pr" and job.status == ScanStatus.QUEUED
    assert job.pr_number == 7 and job.head_sha == "a" * 40 and job.installation_id == 77
    assert job.branch == "feature/cart" and job.base_ref == "main"
    assert job.check_run_id == 987654321012 and job.check_state == "open"
    assert job.triggered_by == test_user.id
    body = fake_app.create.call_args.args[3]
    assert body["head_sha"] == "a" * 40 and body["status"] == "queued" and body["name"] == "Vemirix"
    fake_app.enqueue.assert_awaited_once_with(job.id)


@pytest.mark.asyncio
async def test_only_the_linked_installation_counts(
    client: AsyncClient, app_on, fake_app, db_session, test_workspace, test_user
):
    """Another installation (or a workspace that never linked one) cannot start checks."""
    repo = await _repo(db_session, test_workspace, test_user.id, installation=77)
    resp = await _post(client, "pull_request", _pr_event(repo, installation=99))
    assert resp.json()["result"].startswith("ignored")
    off = await _repo(db_session, test_workspace, test_user.id, pr_checks="off")
    resp = await _post(client, "pull_request", _pr_event(off))
    assert resp.json()["result"].startswith("ignored")
    fake_app.create.assert_not_awaited()


@pytest.mark.asyncio
async def test_new_push_cancels_the_older_check(
    client: AsyncClient, app_on, fake_app, db_session, test_workspace, test_user
):
    repo = await _repo(db_session, test_workspace, test_user.id)
    await _post(client, "pull_request", _pr_event(repo, sha="a" * 40))
    await _post(client, "pull_request", _pr_event(repo, sha="b" * 40, action="synchronize"))

    jobs = (await db_session.execute(
        select(ScanJob).where(ScanJob.repo_id == repo.id).order_by(ScanJob.created_at)
    )).scalars().all()
    assert [j.status for j in jobs] == [ScanStatus.CANCELLED, ScanStatus.QUEUED]
    assert jobs[0].check_state == "closed"
    closed = fake_app.update.call_args_list[0].args[4]
    assert closed["status"] == "completed" and closed["conclusion"] == "cancelled"


@pytest.mark.asyncio
async def test_workspace_cap_skips_with_neutral_check(
    client: AsyncClient, app_on, fake_app, db_session, test_workspace, test_user, monkeypatch
):
    monkeypatch.setattr(settings, "max_pr_checks_per_workspace", 1)
    repo = await _repo(db_session, test_workspace, test_user.id)
    # Other tests share the database; clear this workspace's running PR checks.
    await _post(client, "pull_request", _pr_event(repo, number=1))
    resp = await _post(client, "pull_request", _pr_event(repo, number=2))
    assert resp.json()["result"] == "PR check skipped: workspace busy"
    body = fake_app.update.call_args.args[4]
    assert body["conclusion"] == "neutral"


@pytest.mark.asyncio
async def test_member_who_left_switches_checks_off(
    client: AsyncClient, app_on, fake_app, db_session, test_workspace
):
    repo = await _repo(db_session, test_workspace, user_id=None)
    resp = await _post(client, "pull_request", _pr_event(repo))
    assert resp.json()["result"] == "PR checks off: member left"
    await db_session.refresh(repo)
    assert repo.pr_checks == "off"


@pytest.mark.asyncio
async def test_uninstalling_the_app_switches_checks_off(
    client: AsyncClient, app_on, db_session, test_workspace, test_user
):
    inst = int(uuid.uuid4().int % 10**9)
    repo = await _repo(db_session, test_workspace, test_user.id, installation=inst)
    resp = await _post(client, "installation", {"action": "deleted", "installation": {"id": inst}})
    assert resp.status_code == 202
    await db_session.refresh(repo)
    assert repo.pr_checks == "off" and repo.github_installation_id is None


@pytest.mark.asyncio
async def test_rerequest_runs_again(
    client: AsyncClient, app_on, fake_app, db_session, test_workspace, test_user
):
    repo = await _repo(db_session, test_workspace, test_user.id)
    payload = {
        "action": "rerequested", "installation": {"id": 77},
        "repository": {"id": repo.github_repo_id},
        "check_run": {
            "name": "Vemirix", "head_sha": "c" * 40,
            "pull_requests": [{"number": 9, "head": {"ref": "x", "sha": "c" * 40}, "base": {"ref": "main"}}],
        },
    }
    resp = await _post(client, "check_run", payload)
    assert resp.json()["result"] == "PR check queued for #9"


# ── Turning it on ──────────────────────────────────────────────────────────


@pytest.fixture
def _keys(monkeypatch):
    """GitHub tokens are encrypted at rest, so storing one needs a keyring."""
    from cryptography.fernet import Fernet

    from app.core import crypto

    monkeypatch.setattr(crypto.settings, "encryption_keys", [Fernet.generate_key().decode()], raising=False)
    crypto._keyring.cache_clear()
    yield
    crypto._keyring.cache_clear()


async def _with_github(db, user_id):
    db.add(GitHubIdentity(
        id=new_uuid(), user_id=user_id, github_id=uuid.uuid4().hex[:8],
        github_login="me", access_token="ghu_mine",
    ))
    await db.commit()


@pytest.mark.asyncio
async def test_turn_on_needs_write_access_and_install(
    client: AsyncClient, auth_headers, app_on, fake_app, db_session, test_workspace, test_user, _keys
):
    await _with_github(db_session, test_user.id)
    repo = await _repo(db_session, test_workspace, pr_checks="off", installation=None)
    url = f"/api/v1/workspaces/{test_workspace.id}/repos/{repo.id}/pr-checks"

    with patch("app.services.github_service.GitHubService.get_repo",
               AsyncMock(return_value={"permissions": {"pull": True}})):
        resp = await client.put(url, json={"mode": "high"}, headers=auth_headers)
    assert resp.status_code == 403, resp.text

    fake_app.installation.return_value = None
    with patch("app.services.github_service.GitHubService.get_repo",
               AsyncMock(return_value={"permissions": {"push": True}})):
        resp = await client.put(url, json={"mode": "high"}, headers=auth_headers)
    assert resp.status_code == 422
    assert resp.json()["detail"]["install_url"].startswith("https://github.com/apps/vemirix-test/")

    fake_app.installation.return_value = 77
    with patch("app.services.github_service.GitHubService.get_repo",
               AsyncMock(return_value={"permissions": {"push": True}})):
        resp = await client.put(url, json={"mode": "high"}, headers=auth_headers)
    assert resp.status_code == 200, resp.text
    assert resp.json()["pr_checks"] == "high"
    assert repo.github_installation_id == 77 and repo.pr_checks_by == test_user.id

    assert (await client.put(url, json={"mode": "low"}, headers=auth_headers)).status_code == 422
    resp = await client.put(url, json={"mode": "off"}, headers=auth_headers)
    assert resp.json()["pr_checks"] == "off"


@pytest.mark.asyncio
async def test_turn_on_refused_when_server_not_set_up(
    client: AsyncClient, auth_headers, db_session, test_workspace, monkeypatch
):
    monkeypatch.setattr(settings, "github_app_id", "")
    repo = await _repo(db_session, test_workspace, pr_checks="off", installation=None)
    url = f"/api/v1/workspaces/{test_workspace.id}/repos/{repo.id}/pr-checks"
    resp = await client.put(url, json={"mode": "high"}, headers=auth_headers)
    assert resp.status_code == 422
    info = (await client.get("/api/v1/github/app", headers=auth_headers)).json()
    assert not info["enabled"] and info["install_url"] is None


# ── The check result ───────────────────────────────────────────────────────


def _f(severity, title="Issue", path="app/x.py", line=3, **kw):
    base = dict(
        severity=severity, title=title, description="desc", remediation="fix it",
        file_path=path, line_start=line, line_end=None, suppressed=False, commit_sha=None,
        evidence="SECRET-VALUE",
    )
    base.update(kw)
    return SimpleNamespace(**base)


def _job(status=ScanStatus.SUCCEEDED, **kw):
    return SimpleNamespace(id="job1", status=status, base_ref="main", error_message=None, **kw)


def test_result_fails_at_threshold_and_never_leaks_evidence():
    res = build_check_result(_job(), [_f("high"), _f("low", line=9)], "high")
    assert res["conclusion"] == "failure"
    out = res["output"]
    assert "1 new issue at high or worse" == out["title"]
    assert len(out["annotations"]) == 2
    assert out["annotations"][0]["annotation_level"] == "failure"
    assert "SECRET-VALUE" not in json.dumps(res)


def test_result_passes_below_threshold_and_report_is_neutral():
    findings = [_f("medium")]
    assert build_check_result(_job(), findings, "high")["conclusion"] == "success"
    assert build_check_result(_job(), findings, "medium")["conclusion"] == "failure"
    assert build_check_result(_job(), [_f("critical")], "report")["conclusion"] == "neutral"
    assert build_check_result(_job(), [], "high")["output"]["title"] == "No new security issues"


def test_result_skips_suppressed_and_history_and_caps_annotations():
    many = [_f("medium", line=i + 1) for i in range(80)]
    hidden = [_f("critical", suppressed=True), _f("critical", commit_sha="d" * 40)]
    res = build_check_result(_job(), many + hidden, "high")
    # The history finding still counts (it is new and not dismissed) but has no line to annotate.
    assert res["conclusion"] == "failure"
    assert len(res["output"]["annotations"]) == pr_check_service.MAX_ANNOTATIONS
    assert "Showing 50 of 80" in res["output"]["text"]


def test_failed_scan_is_neutral_not_failure():
    res = build_check_result(_job(ScanStatus.FAILED, ), [], "high")
    assert res["conclusion"] == "neutral"
    assert build_check_result(_job(ScanStatus.CANCELLED), [], "high")["conclusion"] == "cancelled"


# ── PR checks stay out of the repository's own numbers ─────────────────────


@pytest.mark.asyncio
async def test_pr_check_does_not_block_a_manual_scan_or_count_as_latest(db_session, test_workspace, test_user):
    from app.services.repo_service import repo_statuses
    from app.services.scan_service import _enforce_concurrency

    repo = await _repo(db_session, test_workspace, test_user.id)
    db_session.add(ScanJob(
        id=new_uuid(), repo_id=repo.id, status=ScanStatus.RUNNING, mode="pr", pr_number=3,
    ))
    db_session.add(ScanJob(
        id=new_uuid(), repo_id=repo.id, status=ScanStatus.SUCCEEDED, mode="pr", pr_number=3,
        risk_score=90,
    ))
    await db_session.commit()
    await _enforce_concurrency(db_session, repo)  # does not raise
    status = (await repo_statuses(db_session, [repo.id]))[repo.id]
    assert status.latest is None and not status.scanning and status.trend == []


# ── Worker: checking out a pull request ────────────────────────────────────


@pytest.mark.asyncio
async def test_fetch_pull_request_by_sha_then_pr_ref(tmp_path):
    from app.workers.tasks import _fetch_pull_request

    src = tmp_path / "src"
    run = lambda *a: subprocess.run(["git", "-C", str(src), *a], check=True, capture_output=True)  # noqa: E731
    subprocess.run(["git", "init", "-q", str(src)], check=True)
    run("config", "user.email", "t@t"); run("config", "user.name", "t")  # noqa: E702
    run("config", "uploadpack.allowAnySHA1InWant", "true")
    (src / "a.txt").write_text("one")
    run("add", "."); run("commit", "-qm", "one")  # noqa: E702
    (src / "a.txt").write_text("two")
    run("commit", "-qam", "two")
    sha = subprocess.run(["git", "-C", str(src), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    run("update-ref", "refs/pull/5/head", sha)
    run("reset", "-q", "--hard", "HEAD~1")

    dest = tmp_path / "by-sha"
    assert await _fetch_pull_request(f"file://{src}", dest, 5, sha, None) == sha
    assert (dest / "a.txt").read_text() == "two"

    dest2 = tmp_path / "by-ref"
    assert await _fetch_pull_request(f"file://{src}", dest2, 5, "f" * 40, None) == sha


@pytest.mark.asyncio
async def test_worker_uses_installation_token_and_reports_failure(
    app_on, fake_app, db_session, test_workspace, test_user, tmp_path, monkeypatch
):
    from app.workers import tasks
    from tests.conftest import TestSessionLocal

    monkeypatch.setattr(settings, "clone_base_dir", str(tmp_path))
    repo = await _repo(db_session, test_workspace, test_user.id)
    job = ScanJob(
        id=new_uuid(), repo_id=repo.id, status=ScanStatus.QUEUED, mode="pr", branch="feature/x",
        base_ref="main", pr_number=4, head_sha="e" * 40, installation_id=77,
        check_run_id=555, check_state="open",
    )
    db_session.add(job)
    await db_session.commit()

    token = "ghs_installationtoken"
    fetch = AsyncMock(side_effect=RuntimeError(f"fetch failed {token}"))
    with (
        patch.object(tasks, "AsyncSessionLocal", TestSessionLocal),
        patch.object(github_app.GitHubApp, "installation_token", AsyncMock(return_value=token)),
        patch.object(tasks, "_fetch_pull_request", new=fetch),
        patch.object(tasks, "_clone_repo", new=AsyncMock(side_effect=AssertionError("not a PR clone"))),
    ):
        await tasks.run_scan({}, job.id)

    assert fetch.await_args.args[2:4] == (4, "e" * 40)
    assert fetch.await_args.kwargs["token"] == token
    async with TestSessionLocal() as s:
        row = await s.get(ScanJob, job.id)
    assert row.status == ScanStatus.FAILED and token not in row.error_message
    assert row.check_state == "closed"
    bodies = [c.args[4] for c in fake_app.update.call_args_list]
    assert bodies[0]["status"] == "in_progress"
    assert bodies[-1]["status"] == "completed" and bodies[-1]["conclusion"] == "neutral"
    assert token not in json.dumps(bodies)


@pytest.mark.asyncio
async def test_reaper_closes_checks_left_open(app_on, fake_app, db_session, test_workspace, test_user):
    repo = await _repo(db_session, test_workspace, test_user.id)
    job = ScanJob(
        id=new_uuid(), repo_id=repo.id, status=ScanStatus.CANCELLED, mode="pr", base_ref="main",
        pr_number=4, head_sha="e" * 40, installation_id=77, check_run_id=556, check_state="open",
    )
    db_session.add(job)
    await db_session.commit()
    await pr_check_service.close_finished_checks(db_session)
    assert job.check_state == "closed"
