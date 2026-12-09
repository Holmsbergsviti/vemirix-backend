"""
Architecture map (ArchLens).

Covers:
- paths in the model are made relative to the repository; the clone path is not kept
- logic findings: severity per rule kind, ArchLens notes dropped, .vemirixignore honoured
- findings are pinned to the component, file, service, or the only service
- the worker stores the map and pins findings on a real scan (needs Node + ArchLens)
- GET /scans/{id}/architecture: 404 without a map, the model with one, workspace-only
"""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from httpx import AsyncClient
from sqlalchemy import select

from app.core.config import settings
from app.db.base import new_uuid
from app.models.finding import Finding
from app.models.repo import Repo
from app.models.scan_architecture import ScanArchitecture
from app.models.scan_job import ScanJob, ScanStatus
from app.scanners.architecture import (
    ArchitectureScanner,
    archlens_available,
    logic_findings,
    pin_index,
    relativize,
)
from app.scanners.base import IgnoreRules
from app.workers import tasks
from tests.conftest import TestSessionLocal


def _system_model(root: Path) -> dict:
    return {
        "meta": {"mode": "system", "root": str(root), "roots": [str(root / "orders")]},
        "services": [
            {"id": "orders", "root": str(root / "orders")},
            {"id": "web", "root": str(root)},
        ],
        "nodes": [
            {"id": "orders:OrderService", "service": "orders", "category": "component",
             "file": "src/order_service.py", "line": 1, "endLine": 40},
            {"id": "orders:Refunds", "service": "orders", "category": "component",
             "file": "src/order_service.py", "line": 42, "endLine": 60},
            {"id": "web:App", "service": "web", "category": "component", "file": "app.js", "line": 1},
            {"id": "orders:db:pg", "service": "orders", "category": "external", "kind": "database"},
        ],
        "flows": [{"service": "orders", "steps": [{"from": "a", "to": "b", "file": "src/order_service.py"}]}],
        "findings": [
            {"rule": "lost-update", "severity": "warn", "title": "Check-then-write race",
             "message": "balance is read, checked and written back", "file": "src/order_service.py",
             "line": 12, "service": "orders", "component": "OrderService", "method": "pay",
             "node": "orders:OrderService", "solver": False,
             "snippet": {"from": 11, "lines": ["row = db.get(id)", "if row.balance < amount:"]}},
            {"rule": "dead-branch", "severity": "error", "title": "Condition can never be true",
             "message": "x > 14 is always false", "file": "src/order_service.py", "line": 50,
             "service": "orders", "node": "orders:Refunds", "solver": True},
            {"rule": "unreachable-code", "severity": "warn", "title": "Unreachable code",
             "message": "after return", "file": "app.js", "line": 3, "service": "web"},
            {"rule": "query-in-loop", "severity": "info", "title": "Query inside a loop",
             "message": "N+1", "file": "app.js", "line": 9, "service": "web"},
            {"rule": "http-no-timeout", "severity": "warn", "title": "HTTP call without a timeout",
             "message": "no timeout", "file": "generated/client.js", "line": 2, "service": "web"},
        ],
        "rules": {
            "lost-update": {"name": "Check-then-write race", "cwe": "CWE-362: Race Condition",
                            "why": "Two requests both pass the check.", "fix": "Use one atomic UPDATE."},
        },
    }


def test_paths_are_made_relative_to_the_repository(tmp_path):
    m = relativize(_system_model(tmp_path), tmp_path)
    assert [s["root"] for s in m["services"]] == ["orders", ""]
    assert m["nodes"][0]["file"] == "orders/src/order_service.py"
    assert m["nodes"][2]["file"] == "app.js"
    assert m["flows"][0]["steps"][0]["file"] == "orders/src/order_service.py"
    assert m["findings"][0]["file"] == "orders/src/order_service.py"
    assert "root" not in m["meta"] and "roots" not in m["meta"]
    assert str(tmp_path) not in json.dumps(m)


def test_logic_findings_are_scored_by_kind_and_notes_are_dropped(tmp_path):
    m = relativize(_system_model(tmp_path), tmp_path)
    found = logic_findings(m, ignore=IgnoreRules(["generated/"]))
    by_rule = {f.extra["rule"]: f for f in found}
    # A race on a balance is a business-logic hole: warn -> medium.
    assert by_rule["lost-update"].severity == "medium"
    assert by_rule["lost-update"].category == "logic"
    assert by_rule["lost-update"].remediation == "Use one atomic UPDATE."
    assert "CWE-362" in by_rule["lost-update"].description
    assert "11: row = db.get(id)" in by_rule["lost-update"].evidence
    # A correctness bug: error -> medium, warn -> low; proved by the solver -> high confidence.
    assert by_rule["dead-branch"].severity == "medium"
    assert by_rule["dead-branch"].extra["confidence"] == "high"
    assert by_rule["unreachable-code"].severity == "low"
    # ArchLens notes are not reported; ignored paths are not reported.
    assert "query-in-loop" not in by_rule
    assert "http-no-timeout" not in by_rule


def test_findings_are_pinned_to_the_closest_place_on_the_map(tmp_path):
    pin = pin_index(relativize(_system_model(tmp_path), tmp_path))
    assert pin("orders/src/order_service.py", 12) == "orders:OrderService"
    assert pin("orders/src/order_service.py", 50) == "orders:Refunds"
    # Same file, line outside every component: the smallest component in it.
    assert pin("orders/src/order_service.py", 99) == "orders:Refunds"
    # A file no component covers: the service whose folder holds it.
    assert pin("orders/requirements.txt", None) == "orders"
    assert pin("package.json", None) == "web"
    # No file and more than one service: nowhere.
    assert pin(None, None) is None


def test_a_repository_with_one_service_takes_findings_without_a_file():
    pin = pin_index({"services": [{"id": "api", "root": ""}], "nodes": []})
    assert pin(None, None) == "api"
    assert pin_index(None)("x.py", 1) is None


def test_without_archlens_the_scan_goes_on_without_a_map(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "archlens_dir", str(tmp_path / "missing"))
    scanner = ArchitectureScanner(tmp_path)
    assert scanner.scan() == []
    assert scanner.model is None


def test_architecture_runs_in_every_mode():
    from app.core.modes import MODES

    for mode in MODES.values():
        assert ArchitectureScanner in tasks._file_scanner_classes(mode), mode.name


needs_archlens = pytest.mark.skipif(
    not archlens_available(), reason="Node and ArchLens are not installed (set ARCHLENS_DIR)",
)

_SHOP = {
    "requirements.txt": "flask\n",
    "shop/__init__.py": "",
    "shop/db.py": "import sqlite3\n\ndef get_db():\n    return sqlite3.connect('x.db')\n",
    "shop/wallet.py": (
        "from flask import Blueprint, request, g\n"
        "from .db import get_db\n"
        "bp = Blueprint('wallet', __name__)\n\n"
        "@bp.route('/send', methods=('POST',))\n"
        "def send():\n"
        "    db = get_db()\n"
        "    amount = int(request.form.get('amount'))\n"
        "    if amount <= 0:\n"
        "        return 'no'\n"
        "    row = db.execute('SELECT balance FROM accounts WHERE id = ?', (g.uid,)).fetchone()\n"
        "    if row['balance'] < amount:\n"
        "        return 'low'\n"
        "    db.execute('UPDATE accounts SET balance = ? WHERE id = ?', (row['balance'] - amount, g.uid))\n"
        "    return 'ok'\n"
    ),
}


def _write(root: Path, files: dict[str, str]) -> None:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)


@needs_archlens
def test_archlens_maps_a_real_checkout(tmp_path):
    _write(tmp_path, _SHOP)
    scanner = ArchitectureScanner(tmp_path)
    found = scanner.scan()
    assert scanner.model and any(n.get("category") == "component" for n in scanner.model["nodes"])
    assert str(tmp_path) not in json.dumps(scanner.model)
    race = [f for f in found if f.extra["rule"] == "lost-update"]
    assert race and race[0].file_path == "shop/wallet.py" and race[0].severity == "medium"


@needs_archlens
@pytest.mark.asyncio
async def test_the_worker_stores_the_map_and_pins_findings(db_session, test_workspace, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "clone_base_dir", str(tmp_path))
    repo = Repo(
        id=new_uuid(), workspace_id=test_workspace.id, github_repo_id=71001,
        full_name="test/shop", owner="test", name="shop", is_private=True, default_branch="main",
    )
    db_session.add(repo)
    await db_session.commit()
    job = ScanJob(id=new_uuid(), repo_id=repo.id, mode="quick", branch="main")
    db_session.add(job)
    await db_session.commit()

    async def fake_clone(url, dest, **kwargs):
        _write(Path(dest), _SHOP)
        return "abc123"

    with (
        patch.object(tasks, "AsyncSessionLocal", TestSessionLocal),
        patch("app.services.github_tokens.workspace_token", new=AsyncMock(return_value="ghu_x")),
        patch.object(tasks, "_clone_repo", new=fake_clone),
        patch.object(tasks, "DepsScanner") as deps,
    ):
        deps.name = "deps"
        deps.return_value.scan.return_value = []
        await tasks.run_scan({}, job.id)

    async with TestSessionLocal() as s:
        stored = await s.get(ScanJob, job.id)
        assert stored.status == ScanStatus.SUCCEEDED, stored.error_message
        arch = await s.scalar(select(ScanArchitecture).where(ScanArchitecture.scan_job_id == job.id))
        assert arch is not None
        model = json.loads(arch.model)
        findings = (await s.scalars(select(Finding).where(Finding.scan_job_id == job.id))).all()
    logic = [f for f in findings if f.category == "logic"]
    assert logic, [f.title for f in findings]
    node_ids = {n["id"] for n in model["nodes"]} | {s["id"] for s in model["services"]}
    assert all(f.arch_node_id in node_ids for f in logic)
    # Logic findings count in the score like any other.
    assert stored.risk_score and stored.risk_score > 0


async def _scan(db_session, workspace, github_id: int) -> ScanJob:
    repo = Repo(
        id=new_uuid(), workspace_id=workspace.id, github_repo_id=github_id,
        full_name="test/arch", owner="test", name="arch", is_private=False, default_branch="main",
    )
    db_session.add(repo)
    await db_session.flush()
    job = ScanJob(id=new_uuid(), repo_id=repo.id, status="succeeded", mode="standard")
    db_session.add(job)
    await db_session.commit()
    return job


@pytest.mark.asyncio
async def test_a_scan_without_a_map_answers_404(client: AsyncClient, auth_headers, test_workspace, db_session):
    job = await _scan(db_session, test_workspace, 71002)
    resp = await client.get(f"/api/v1/scans/{job.id}/architecture", headers=auth_headers)
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_the_map_is_returned_with_the_scan(client: AsyncClient, auth_headers, test_workspace, db_session):
    job = await _scan(db_session, test_workspace, 71003)
    model = {"meta": {"version": "1.0.0"}, "services": [{"id": "api", "root": ""}], "nodes": []}
    db_session.add(ScanArchitecture(scan_job_id=job.id, archlens_version="1.0.0", model=json.dumps(model)))
    db_session.add(Finding(
        scan_job_id=job.id, category="logic", severity="medium", title="t", description="d",
        fingerprint="f" * 16, arch_node_id="api",
    ))
    await db_session.commit()

    resp = await client.get(f"/api/v1/scans/{job.id}/architecture", headers=auth_headers)
    assert resp.status_code == 200
    body = resp.json()
    assert body == {"scan_id": job.id, "archlens_version": "1.0.0", "model": model}

    findings = (await client.get(f"/api/v1/scans/{job.id}/findings", headers=auth_headers)).json()
    assert findings[0]["category"] == "logic" and findings[0]["arch_node_id"] == "api"


@pytest.mark.asyncio
async def test_another_workspace_cannot_read_the_map(client: AsyncClient, auth_headers, db_session):
    from app.models.workspace import Workspace

    ws = Workspace(id=new_uuid(), name="Other", slug=f"other-{new_uuid()[:8]}")
    db_session.add(ws)
    await db_session.flush()
    job = await _scan(db_session, ws, 71004)
    db_session.add(ScanArchitecture(scan_job_id=job.id, model="{}"))
    await db_session.commit()

    resp = await client.get(f"/api/v1/scans/{job.id}/architecture", headers=auth_headers)
    assert resp.status_code in (403, 404)
    assert "model" not in resp.text


def test_summary_lists_real_outside_systems_only():
    from app.scanners.architecture import summary

    model = {"nodes": [
        {"id": "a", "category": "external", "kind": "database", "name": "PostgreSQL · app"},
        {"id": "b", "category": "external", "kind": "external", "name": "api.github.com"},
        {"id": "c", "category": "external", "kind": "external", "name": 'query-param(req, "url")'},
        {"id": "d", "category": "external", "kind": "external", "name": "external-api"},
        {"id": "e", "category": "external", "kind": "external", "name": 'args["url"]'},
        {"id": "f", "category": "external", "kind": "external", "name": "api.github.com"},
    ]}
    names = [e["name"] for e in summary(model)["external"]]
    assert names == ["PostgreSQL · app", "api.github.com", "other HTTP endpoints (URL set at runtime)"]
