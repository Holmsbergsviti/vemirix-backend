"""
"Fix with AI": the agent's rails, who may ask, and the worker end to end.

The model is scripted, so these pin what must hold whatever a model does.
"""
from __future__ import annotations

import json
import shutil
import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from sqlalchemy import select

from app.ai.agent.fix import FixAgent, FixBudget
from app.core.config import settings
from app.db.base import new_uuid
from app.models.ai_usage import AIUsageRecord
from app.models.finding import Finding
from app.models.fix_attempt import FixAttempt, FixStatus
from app.models.repo import Repo
from app.models.scan_job import ScanJob, ScanStatus
from app.scanners.normalize import CanonicalFinding
from app.services import github_app
from app.services.fix_service import fail_stale_fixes
from app.workers import fix as fix_worker
from tests.conftest import TestSessionLocal
from tests.test_pr_checks import _keys, _with_github, app_on  # noqa: F401 - fixtures
from tests.test_triage_agent import ScriptedProvider

APP = '''\
import requests
from flask import Flask, request

app = Flask(__name__)
API_PASSWORD = "hunter2hunter2"


@app.route("/fetch")
def fetch():
    url = request.args["url"]
    return requests.get(url, timeout=5).text
'''
OLD = '    url = request.args["url"]\n    return requests.get(url, timeout=5).text\n'
GOOD = '''\
    name = request.args["name"]
    if name not in HOSTS:
        return "unknown host", 400
    return requests.get(HOSTS[name], timeout=5).text
'''


@pytest.fixture
def repo_dir(tmp_path):
    root = tmp_path / "src"
    (root / ".github" / "workflows").mkdir(parents=True)
    (root / "app.py").write_text(APP)
    (root / "crlf.py").write_bytes(b"a = 1\r\nb = 2\r\n")
    (root / ".github" / "workflows" / "ci.yml").write_text("on: push\n")
    (root / "link.py").symlink_to("app.py")
    return root


def _target(**kw) -> CanonicalFinding:
    base = dict(
        scanner="sast", category="sast", severity="high", confidence=0.9, title="SSRF",
        description="d", fingerprint="f", file_path="app.py", line_start=11,
    )
    return CanonicalFinding(**{**base, **kw})


def _edit(old, new, path="app.py"):
    return ("edit_file", {"path": path, "old_text": old, "new_text": new})


SUBMIT = ("submit_fix", {"summary": "Only known hosts are fetched now."})


async def _run(repo_dir, turns, check=None, budget=None):
    provider = ScriptedProvider(turns)
    agent = FixAgent(provider, budget=budget)
    result = await agent.run(repo_dir, _target(), check or AsyncMock(return_value=None))
    return result, provider


# ── The agent's rails ──────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_a_passing_edit_is_returned_with_its_diff(repo_dir):
    result, provider = await _run(repo_dir, [[_edit(OLD, GOOD), SUBMIT]])
    assert result.ok and set(result.files) == {"app.py"}
    assert '+    if name not in HOSTS:' in result.diff
    assert "hunter2hunter2" in result.files["app.py"]     # the real file is untouched elsewhere
    assert "hunter2hunter2" not in provider.briefs[0]     # and the model never saw it


@pytest.mark.asyncio
@pytest.mark.parametrize("call, why", [
    (_edit("timeout=9", "timeout=1"), "appears 0 times"),
    (_edit("request", "req"), "exactly once"),
    (_edit("on: push", "on: pull_request_target", ".github/workflows/ci.yml"), "must not be changed"),
    (_edit("import requests\n", "import requests  # nosec\n"), "silence"),
    (_edit("import requests\n", "import requests\u202e\n"), "invisible"),
    (_edit("import requests\n", "import (\n"), "syntax error"),
    (_edit("import requests\n", "x = '****REDACTED****'\n"), "masked"),
    (_edit("a = 1", "a = 2", "crlf.py"), "Read crlf.py"),
    (_edit("import requests\n", "import os\n", "link.py"), "symbolic link"),
    (_edit("import requests\n", "import os\n", "../../etc/passwd"), "outside"),
    (_edit("import requests\n", "x = 1\n" * 300), "limit is 200"),
    (SUBMIT, "Nothing has changed"),
])
async def test_refused_edits_change_nothing(repo_dir, call, why):
    read = ("read_file", {"path": ".github/workflows/ci.yml", "start_line": 1, "end_line": 2})
    result, provider = await _run(repo_dir, [[read, call], [("give_up", {"reason": "stop"})]])
    assert why in provider.results[0][1].content and provider.results[0][1].is_error
    assert not result.ok and result.error == "No safe automatic fix: stop"
    assert (repo_dir / "app.py").read_text() == APP


@pytest.mark.asyncio
async def test_crlf_files_keep_their_line_endings(repo_dir):
    read = ("read_file", {"path": "crlf.py", "start_line": 1, "end_line": 2})
    result, _ = await _run(repo_dir, [[read, _edit("a = 1\nb = 2", "a = 3\nb = 2", "crlf.py"), SUBMIT]])
    assert result.files["crlf.py"] == "a = 3\r\nb = 2\r\n"


@pytest.mark.asyncio
async def test_a_failed_check_goes_back_and_runs_out(repo_dir):
    check = AsyncMock(side_effect=["still there", None])
    result, provider = await _run(repo_dir, [[_edit(OLD, GOOD), SUBMIT], [SUBMIT]], check)
    assert result.ok and "still there" in provider.results[0][1].content

    shutil.copy(repo_dir / "link.py", repo_dir / "x.py")
    check = AsyncMock(return_value="still there")
    result, _ = await _run(
        repo_dir, [[_edit("timeout=5", "timeout=6")], [SUBMIT], [SUBMIT], [SUBMIT]], check,
        FixBudget(max_checks=2),
    )
    assert not result.ok and "passes the scanners" in result.error and check.await_count == 2


@pytest.mark.asyncio
async def test_spend_is_bounded(repo_dir):
    read = [("read_file", {"path": "app.py", "start_line": 1, "end_line": 2})]
    result, _ = await _run(repo_dir, [read] * 50, budget=FixBudget(max_tokens=3000))
    assert result.steps == 3 and "token budget" in result.error


def test_pr_text_cannot_ping_close_or_hide():
    text = fix_worker._plain("hi @torvalds fixes #12 <!-- x --> <img src=y> ![a](b)", 500)
    assert "@torvalds" not in text and "#12" not in text
    assert "<!--" not in text and "<img" not in text and "![" not in text


# ── Asking ─────────────────────────────────────────────────────────────────


@pytest.fixture
def ready(app_on, _keys, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings, "anthropic_api_key", "sk-test")
    monkeypatch.setattr(settings, "ai_default_provider", "anthropic")
    with (
        patch("app.services.github_service.GitHubService.get_repo",
              AsyncMock(return_value={"permissions": {"push": True}})) as get_repo,
        patch.object(github_app.GitHubApp, "repo_installation", AsyncMock(return_value=77)) as inst,
        patch.object(github_app.GitHubApp, "pull_request_is_open", AsyncMock(return_value=True)) as is_open,
        patch("app.workers.queue.enqueue_fix", AsyncMock()) as enqueue,
    ):
        yield SimpleNamespace(get_repo=get_repo, installation=inst, is_open=is_open, enqueue=enqueue)


async def _seed(db, workspace, finding: dict | None = None, **job):
    repo = Repo(
        id=new_uuid(), workspace_id=workspace.id, github_repo_id=int(uuid.uuid4().int % 10**9),
        full_name="acme/shop", owner="acme", name="shop", is_private=True, default_branch="main",
    )
    db.add(repo)
    await db.flush()
    scan = ScanJob(**{**dict(
        id=new_uuid(), repo_id=repo.id, status=ScanStatus.SUCCEEDED, mode="standard", branch="main",
        commit_hash="a" * 40,
    ), **job})
    db.add(scan)
    await db.flush()
    f = Finding(**{**dict(
        id=new_uuid(), scan_job_id=scan.id, category="sast", severity="high", confidence=0.9,
        title="SSRF", description="d", file_path="app.py", line_start=11, fingerprint="f1",
    ), **(finding or {})})
    db.add(f)
    await db.commit()
    return repo, scan, f


def _url(scan, f):
    return f"/api/v1/scans/{scan.id}/findings/{f.id}/fix"


@pytest.mark.asyncio
async def test_request_queues_once_and_respects_an_open_pr(
    client, auth_headers, ready, db_session, test_workspace, test_user
):
    await _with_github(db_session, test_user.id)
    _, scan, f = await _seed(db_session, test_workspace)
    resp = await client.post(_url(scan, f), headers=auth_headers)
    assert resp.status_code == 202, resp.text
    assert resp.json()["status"] == "queued" and resp.json()["base_branch"] == "main"
    ready.enqueue.assert_awaited_once_with(resp.json()["id"])
    assert (await client.post(_url(scan, f), headers=auth_headers)).status_code == 409

    attempt = await db_session.get(FixAttempt, resp.json()["id"])
    attempt.status, attempt.pr_number, attempt.pr_url = FixStatus.SUCCEEDED, 9, "https://github.com/x"
    await db_session.commit()
    resp = await client.post(_url(scan, f), headers=auth_headers)
    assert resp.status_code == 409 and resp.json()["detail"]["pr_number"] == 9
    ready.is_open.return_value = False      # closed unmerged: may be asked for again
    assert (await client.post(_url(scan, f), headers=auth_headers)).status_code == 202
    listed = (await client.get(f"/api/v1/scans/{scan.id}/fixes", headers=auth_headers)).json()
    assert {a["status"] for a in listed} == {"queued", "succeeded"}


@pytest.mark.asyncio
@pytest.mark.parametrize("finding, job", [
    ({"category": "secrets"}, {}),
    ({"category": "auth"}, {}),
    ({"category": "dependencies"}, {}),
    ({"file_path": None}, {}),
    ({"commit_sha": "b" * 40}, {}),
    ({"suppressed": True}, {}),
    ({}, {"pr_number": 3, "mode": "pr"}),
    ({}, {"status": ScanStatus.RUNNING}),
])
async def test_what_code_cannot_fix_is_refused(
    client, auth_headers, ready, db_session, test_workspace, finding, job
):
    _, scan, f = await _seed(db_session, test_workspace, finding, **job)
    assert (await client.post(_url(scan, f), headers=auth_headers)).status_code == 422
    ready.enqueue.assert_not_awaited()


@pytest.mark.asyncio
async def test_needs_membership_write_access_and_a_provider(
    client, auth_headers, ready, db_session, test_workspace, test_user, monkeypatch
):
    await _with_github(db_session, test_user.id)
    _, scan, f = await _seed(db_session, test_workspace)
    ready.get_repo.return_value = {"permissions": {"pull": True}}
    assert (await client.post(_url(scan, f), headers=auth_headers)).status_code == 403
    ready.get_repo.return_value = {"id": 1, "permissions": {"push": True}}   # name taken over
    assert (await client.post(_url(scan, f), headers=auth_headers)).status_code == 422

    monkeypatch.setattr(settings, "anthropic_api_key", "")
    assert (await client.post(_url(scan, f), headers=auth_headers)).status_code == 422
    info = (await client.get("/api/v1/github/app", headers=auth_headers)).json()
    assert info["enabled"] and not info["fix_enabled"] and "AI provider" in info["fix_unavailable_reason"]

    from app.models.workspace import Workspace
    other = Workspace(id=new_uuid(), name="o", slug=uuid.uuid4().hex[:8])
    db_session.add(other)
    await db_session.commit()
    _, scan, f = await _seed(db_session, other)
    assert (await client.post(_url(scan, f), headers=auth_headers)).status_code in (403, 404)
    ready.enqueue.assert_not_awaited()


# ── The worker ─────────────────────────────────────────────────────────────


class _GitHub:
    """GitHub's REST API, as far as opening a pull request goes."""

    def __init__(self, fail_pr=False, deny_write=False):
        self.calls: list[tuple[str, str, dict]] = []
        self.fail_pr, self.deny_write = fail_pr, deny_write

    def __call__(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else {}
        path = request.url.path
        self.calls.append((request.method, path, body))
        if path.endswith("/installation"):
            return httpx.Response(200, json={"id": 77})
        if path.endswith("/access_tokens"):
            return httpx.Response(422 if self.deny_write else 201, json={"token": "ghs_write"})
        if path.endswith("/pulls"):
            if self.fail_pr:
                return httpx.Response(500, json={})
            return httpx.Response(201, json={"number": 12, "html_url": "https://github.com/acme/shop/pull/12"})
        if request.method == "DELETE":
            return httpx.Response(204)
        return httpx.Response(200, json={"sha": "c" * 40, "tree": {"sha": "d" * 40}})

    def body(self, suffix: str) -> dict:
        return next(b for m, p, b in self.calls if m == "POST" and p.endswith(suffix))


async def _work(db, workspace, repo_dir, tmp_path, monkeypatch, turns, github, finding=None):
    monkeypatch.setattr(settings, "clone_base_dir", str(tmp_path))
    if finding is None:
        from app.scanners.base import IgnoreRules
        found = [x for x in fix_worker._scan(repo_dir, IgnoreRules.for_repo(repo_dir)) if x.line_start == 11]
        finding = {"category": found[0].category, "title": found[0].title}
    repo, scan, f = await _seed(db, workspace, finding)
    attempt = FixAttempt(
        id=new_uuid(), repo_id=repo.id, scan_job_id=scan.id, finding_id=f.id, match_key="k",
        status=FixStatus.QUEUED, base_branch="main",
    )
    db.add(attempt)
    await db.commit()

    async def clone(url, target, **kw):
        assert kw["token"] == "ghs_write" and "ghs_write" not in url
        shutil.copytree(repo_dir, target, dirs_exist_ok=True, symlinks=True)
        return "b" * 40

    real = httpx.AsyncClient
    provider = ScriptedProvider(turns)
    with (
        patch.object(fix_worker, "AsyncSessionLocal", TestSessionLocal),
        patch.object(fix_worker, "_clone_repo", new=clone),
        patch.object(fix_worker, "get_provider", return_value=provider),
        patch.object(github_app.httpx, "AsyncClient",
                     lambda **kw: real(transport=httpx.MockTransport(github), **kw)),
    ):
        await fix_worker.run_fix({}, attempt.id)
    async with TestSessionLocal() as s:
        return await s.get(FixAttempt, attempt.id), provider


HOSTS = _edit("app = Flask(__name__)\n", 'app = Flask(__name__)\nHOSTS = {"a": "https://a.example.com"}\n')


@pytest.mark.asyncio
async def test_worker_opens_a_verified_pull_request(
    app_on, db_session, test_workspace, repo_dir, tmp_path, monkeypatch  # noqa: F811
):
    github = _GitHub()
    # The first submit leaves the finding in place and must be bounced.
    turns = [[_edit("timeout=5", "timeout=6"), SUBMIT], [HOSTS, _edit(OLD.replace("5", "6"), GOOD), SUBMIT]]
    row, provider = await _work(db_session, test_workspace, repo_dir, tmp_path, monkeypatch, turns, github)
    assert row.status == FixStatus.SUCCEEDED, row.error_message
    assert "still reports" in provider.results[0][1].content
    assert row.verification == "verified" and row.pr_number == 12
    assert row.head_branch.startswith("vemirix/fix-") and "+HOSTS" in row.diff

    assert github.body("/access_tokens")["permissions"] == {"contents": "write", "pull_requests": "write"}
    assert len(github.body("/access_tokens")["repository_ids"]) == 1
    tree = github.body("/git/trees")
    assert [(t["path"], t["mode"]) for t in tree["tree"]] == [("app.py", "100644")]
    assert github.body("/git/commits")["parents"] == ["b" * 40]
    pr = github.body("/pulls")
    assert pr["base"] == "main" and pr["head"] == row.head_branch and "not** run" in pr["body"]
    assert "hunter2hunter2" not in json.dumps(pr) + row.diff
    async with TestSessionLocal() as s:
        usage = await s.scalar(select(AIUsageRecord).where(AIUsageRecord.scan_job_id == row.scan_job_id))
    assert usage.task_name == "ai_fix" and usage.prompt_tokens == 2000


@pytest.mark.asyncio
async def test_worker_failures_open_nothing(
    app_on, db_session, test_workspace, repo_dir, tmp_path, monkeypatch  # noqa: F811
):
    async def go(turns, github, finding=None):
        return await _work(db_session, test_workspace, repo_dir, tmp_path, monkeypatch, turns, github, finding)

    good = [[HOSTS, _edit(OLD, GOOD), SUBMIT]]
    github = _GitHub()
    row, _ = await go([[("give_up", {"reason": "needs a design decision"})]], github)
    assert row.status == FixStatus.FAILED and "design decision" in row.error_message
    assert not any(p.endswith("/pulls") for _, p, _ in github.calls)

    row, provider = await go(good, _GitHub(deny_write=True))
    assert "Contents and Pull requests" in row.error_message and not provider.briefs   # no AI spend

    row, provider = await go(good, _GitHub(), {"title": "Something the branch no longer has"})
    assert "no longer report this" in row.error_message and not provider.briefs

    github = _GitHub(fail_pr=True)
    row, _ = await go(good, github)
    assert row.status == FixStatus.FAILED and row.pr_number is None
    assert any(m == "DELETE" for m, _, _ in github.calls)      # no orphan branch


@pytest.mark.asyncio
async def test_a_silent_scanner_is_not_a_fix(repo_dir):
    before = [_target(), _target(file_path="other.py")]
    with patch.object(fix_worker, "_scan", return_value=[]):
        with pytest.raises(RuntimeError):
            await fix_worker._rescan(repo_dir, None, before, {"app.py"})


@pytest.mark.asyncio
async def test_redelivered_and_stale_attempts(db_session, test_workspace):
    from datetime import UTC, datetime, timedelta
    repo, scan, f = await _seed(db_session, test_workspace)
    row = FixAttempt(
        id=new_uuid(), repo_id=repo.id, scan_job_id=scan.id, finding_id=f.id, match_key="k",
        status=FixStatus.RUNNING, base_branch="main", started_at=datetime.now(UTC) - timedelta(hours=2),
    )
    db_session.add(row)
    await db_session.commit()
    with patch.object(fix_worker, "AsyncSessionLocal", TestSessionLocal), \
         patch.object(fix_worker, "_run", AsyncMock()) as run:
        await fix_worker.run_fix({}, row.id)
    run.assert_not_awaited()
    await fail_stale_fixes(db_session)
    await db_session.commit()
    await db_session.refresh(row)
    assert row.status == FixStatus.FAILED
