"""
Agent API: Vemirix for AI agents, CI jobs and scripts.

Purpose:
- A small, stable surface authenticated by workspace API keys
  (`Authorization: Bearer vmx_...`): list repositories, start a scan, wait for
  it, read findings, fetch the report.
- The same operations are exposed as MCP tools at /mcp; both call
  app/services/agent_service.py.

Typical flow: GET /repos -> POST /scans -> GET /scans/{id}?wait_seconds=25
until `done` -> GET /scans/{id}/summary -> GET /scans/{id}/findings.
Docs: docs/agents.md.
"""
from __future__ import annotations

from fastapi import APIRouter, Query
from fastapi.responses import RedirectResponse, Response
from pydantic import BaseModel, Field

from app.api.agent_deps import AgentDep
from app.api.deps import DBDep
from app.services import agent_service as svc
from app.services.agent_service import (
    MAX_PAGE,
    MAX_WAIT_SECONDS,
    AgentFindingChange,
    AgentFindingDetail,
    AgentFindingPage,
    AgentRepo,
    AgentScan,
    AgentScanMode,
    AgentScanSummary,
    AgentWhoAmI,
)

router = APIRouter(prefix="/agent", tags=["agent"])


class AgentStartScanRequest(BaseModel):
    # Vemirix repository id, or GitHub "owner/name".
    repo: str
    mode: str = "standard"
    branch: str | None = None
    # pr mode only: the branch to diff against (default: the default branch).
    base_ref: str | None = None


class AgentDismissRequest(BaseModel):
    # "false_positive": the scanner is wrong. "accepted_risk": it is right, and
    # the team has decided to live with it.
    kind: str = Field(pattern="^(false_positive|accepted_risk)$")
    # Required for a key: the only record of why the finding stopped counting.
    reason: str = Field(min_length=10, max_length=2000)


@router.get("/whoami", response_model=AgentWhoAmI)
async def agent_whoami(p: AgentDep):
    """The key, its scopes, and the workspace and person it acts for."""
    return svc.whoami(p)


@router.get("/repos", response_model=list[AgentRepo])
async def agent_list_repos(p: AgentDep, db: DBDep):
    return await svc.list_repos(db, p)


@router.get("/scan-modes", response_model=list[AgentScanMode])
async def agent_list_modes(p: AgentDep):
    return svc.list_modes(p)


@router.post("/scans", response_model=AgentScan, status_code=202)
async def agent_start_scan(body: AgentStartScanRequest, p: AgentDep, db: DBDep):
    """Queue a scan. Needs the `scan` scope. Poll GET /scans/{id} until `done`."""
    return await svc.start_scan(db, p, body.repo, body.mode, body.branch, body.base_ref)


@router.get("/scans", response_model=list[AgentScan])
async def agent_list_scans(
    p: AgentDep, db: DBDep,
    repo: str | None = None,
    limit: int = Query(default=20, ge=1, le=MAX_PAGE),
):
    """Recent scans in the workspace, newest first; `repo` narrows to one repository."""
    return await svc.list_scans(db, p, repo, limit)


@router.get("/scans/{scan_id}", response_model=AgentScan)
async def agent_get_scan(
    scan_id: str, p: AgentDep, db: DBDep,
    wait_seconds: int = Query(default=0, ge=0, le=MAX_WAIT_SECONDS),
):
    """The scan's state. `wait_seconds` long-polls until it is done or time is up."""
    return await svc.get_scan(db, p, scan_id, wait_seconds)


@router.post("/scans/{scan_id}/cancel", response_model=AgentScan)
async def agent_cancel_scan(scan_id: str, p: AgentDep, db: DBDep):
    return await svc.cancel_scan(db, p, scan_id)


@router.get("/scans/{scan_id}/architecture", response_model=svc.AgentArchitecture)
async def agent_scan_architecture(
    scan_id: str, p: AgentDep, db: DBDep, file_path: str | None = None, line: int | None = None,
):
    """
    A digest of the scan's architecture map: services, entry points, outside
    systems, components with the most findings. With `file_path` (and `line`),
    also the component it is in and which entry points reach it. 404 without a map.
    """
    return await svc.scan_architecture(db, p, scan_id, file_path=file_path, line=line)


@router.get("/scans/{scan_id}/summary", response_model=AgentScanSummary)
async def agent_scan_summary(scan_id: str, p: AgentDep, db: DBDep):
    """Counts, the ten most severe findings, and the AI summary if the scan had one."""
    return await svc.scan_summary(db, p, scan_id)


@router.get("/scans/{scan_id}/findings", response_model=AgentFindingPage)
async def agent_list_findings(
    scan_id: str, p: AgentDep, db: DBDep,
    min_severity: str | None = None,
    category: str | None = None,
    file_path: str | None = Query(default=None, description="Only findings under this path prefix."),
    include_suppressed: bool = False,
    detail: bool = False,
    limit: int = Query(default=50, ge=1, le=MAX_PAGE),
    offset: int = Query(default=0, ge=0),
):
    """Findings, most severe first, paginated. `detail=true` adds evidence and remediation."""
    return await svc.list_findings(
        db, p, scan_id, min_severity, category, file_path, include_suppressed, detail, limit, offset
    )


@router.get("/findings/{finding_id}", response_model=AgentFindingDetail)
async def agent_get_finding(finding_id: str, p: AgentDep, db: DBDep):
    return await svc.get_finding(db, p, finding_id)


@router.post("/findings/{finding_id}/dismiss", response_model=AgentFindingChange)
async def agent_dismiss_finding(finding_id: str, body: AgentDismissRequest, p: AgentDep, db: DBDep):
    """
    Dismiss a finding. Needs the `triage` scope. It leaves the score now, and
    matching findings are dismissed in later scans of the repository.
    """
    return await svc.dismiss_finding(db, p, finding_id, body.kind, body.reason)


@router.delete("/findings/{finding_id}/dismiss", response_model=AgentFindingChange)
async def agent_restore_finding(finding_id: str, p: AgentDep, db: DBDep):
    """Count a dismissed finding again. Needs the `triage` scope."""
    return await svc.restore_finding(db, p, finding_id)


@router.get("/scans/{scan_id}/report")
async def agent_scan_report(scan_id: str, p: AgentDep, db: DBDep):
    """The PDF report of a succeeded scan."""
    from app.services.report_service import render_pdf_for_scan
    from app.services.storage_service import get_pdf_download_url, is_s3_backend

    job = await svc.report_scan(db, p, scan_id)
    if is_s3_backend() and job.pdf_path:
        return RedirectResponse(url=await get_pdf_download_url(job.pdf_path), status_code=302)
    pdf_bytes = await render_pdf_for_scan(db, scan_id)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="vemirix-report-{scan_id[:8]}.pdf"',
            "Cache-Control": "private, no-store",
        },
    )
