"""
Scan job endpoints.

Purpose:
- Create scan jobs, get status, list findings, download PDF reports.
"""
from __future__ import annotations

import json

from fastapi import APIRouter
from pydantic import BaseModel, Field, field_validator

from app.api.deps import CurrentUser, DBDep
from app.core.config import settings
from app.core.errors import NotFoundError
from app.core.logging import get_logger
from app.core.modes import DEFAULT_MODE, MODES, unavailable_reason
from app.core.plans import get_budget
from app.models.scan_job import ScanStatus
from app.services import activity_service, fix_service, suppression_service, tracking_service
from app.services.scan_service import (
    cancel_scan,
    compare_scan,
    create_scan_job,
    get_scan_architecture,
    get_scan_job,
    list_findings,
)

router = APIRouter(prefix="/scans", tags=["scans"])
logger = get_logger(__name__)


class CreateScanRequest(BaseModel):
    repo_id: str
    # "quick", "standard", "deep", "pr" or "live"; see GET /scans/modes.
    mode: str = DEFAULT_MODE
    # Any branch of the repository; the default branch when omitted.
    branch: str | None = None
    # pr mode only: the base branch to diff against. Defaults to the
    # repository's default branch. Ignored by the other modes.
    base_ref: str | None = None

    @field_validator("mode")
    @classmethod
    def _legacy_mode(cls, v: str) -> str:
        # Clients written before modes existed send "safe", which ran what
        # standard runs. "aggressive" is refused: it was never implemented.
        return DEFAULT_MODE if v == "safe" else v


class ScanModeOut(BaseModel):
    mode: str
    label: str
    description: str
    available: bool
    # Why the mode cannot be used here; null when it can.
    reason: str | None


class ExecutiveSummaryOut(BaseModel):
    overview: str
    top_risks: list[str] = []
    immediate_actions: list[str] = []
    positive_notes: list[str] = []


class FixStepOut(BaseModel):
    order: int
    title: str
    finding_titles: list[str] = []
    action: str
    verification: str
    # "immediate", "short_term" or "long_term"
    priority: str


class FixPlanOut(BaseModel):
    summary: str
    steps: list[FixStepOut] = []


class ScanJobOut(BaseModel):
    id: str
    repo_id: str
    status: str
    mode: str
    risk_score: int | None
    # Scoring formula behind `risk_score`. null on scans made before the
    # formula was versioned. Only compare scores that share this value.
    score_version: int | None
    findings_count: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    info_count: int
    commit_hash: str | None
    branch: str | None
    base_ref: str | None
    # Set when a pull request started the scan (PR checks); head_sha is the
    # PR commit the GitHub check run is attached to.
    pr_number: int | None = None
    head_sha: str | None = None
    started_at: str | None
    finished_at: str | None
    error_message: str | None
    created_at: str
    # Written by the AI stage; null for scans without one (quick mode, no
    # provider configured) and for scans still running.
    executive_summary: ExecutiveSummaryOut | None = None
    fix_plan: FixPlanOut | None = None


class FindingAssigneeOut(BaseModel):
    id: str
    name: str


class FindingOut(BaseModel):
    id: str
    category: str
    severity: str
    confidence: float
    title: str
    description: str
    file_path: str | None
    line_start: int | None
    line_end: int | None
    evidence: str | None
    remediation: str | None
    cve_id: str | None
    cvss_score: float | None
    ai_explanation: str | None
    ai_fix_step: str | None
    fingerprint: str
    # Set only for findings that exist in git history but not in the checkout.
    commit_sha: str | None = None
    # AI triage agent: "exploitable", "needs_review" or "not_exploitable", and
    # why. agent_reported: an issue the agent found that no scanner reported.
    agent_verdict: str | None = None
    agent_rationale: str | None = None
    agent_reported: bool = False
    # True for findings left out of the score: dismissed by triage, or
    # suppressed by a person. Only returned with include_suppressed=true.
    suppressed: bool = False
    suppressed_reason: str | None = None
    # Where the finding sits on the scan's architecture map: a component id
    # (contains ':') or a service id. Null when it has no place on the map.
    arch_node_id: str | None = None
    # Team workflow, kept for the repository across scans: "open",
    # "in_progress" or "fixed", and who owns it (a workspace member, or null).
    # status_reopened: marked fixed, but a later scan still found it.
    status: str = "open"
    assignee: FindingAssigneeOut | None = None
    status_reopened: bool = False


def _stored(model: type[BaseModel], raw: str | None, job_id: str) -> BaseModel | None:
    """A model from a stored JSON column, or None if it is empty or no longer parses."""
    if not raw:
        return None
    try:
        return model.model_validate(json.loads(raw))
    except (ValueError, TypeError) as e:
        # An old or hand-edited row must not take the whole scan view down.
        logger.warning("Unreadable stored AI output", job_id=job_id, model=model.__name__, error=str(e))
        return None


def _finding_out(f, t: tracking_service.Tracking | None = None) -> FindingOut:
    t = t or tracking_service.Tracking()
    return FindingOut(
        status=t.status, status_reopened=t.reopened,
        assignee=FindingAssigneeOut(id=t.assignee_id, name=t.assignee_name or "")
        if t.assignee_id else None,
        id=f.id, category=f.category, severity=f.severity, confidence=f.confidence,
        title=f.title, description=f.description, file_path=f.file_path,
        line_start=f.line_start, line_end=f.line_end, evidence=f.evidence,
        remediation=f.remediation, cve_id=f.cve_id, cvss_score=f.cvss_score,
        ai_explanation=f.ai_explanation, ai_fix_step=f.ai_fix_step, fingerprint=f.fingerprint,
        commit_sha=f.commit_sha,
        agent_verdict=f.agent_verdict, agent_rationale=f.agent_rationale,
        agent_reported=f.agent_reported,
        suppressed=f.suppressed, suppressed_reason=f.suppressed_reason,
        arch_node_id=f.arch_node_id,
    )


def _job_out(j) -> ScanJobOut:
    return ScanJobOut(
        id=j.id, repo_id=j.repo_id, status=j.status, mode=j.mode,
        risk_score=j.risk_score, score_version=j.score_version,
        findings_count=j.findings_count,
        critical_count=j.critical_count, high_count=j.high_count,
        medium_count=j.medium_count, low_count=j.low_count, info_count=j.info_count,
        commit_hash=j.commit_hash, branch=j.branch, base_ref=j.base_ref,
        pr_number=j.pr_number, head_sha=j.head_sha,
        started_at=j.started_at.isoformat() if j.started_at else None,
        finished_at=j.finished_at.isoformat() if j.finished_at else None,
        error_message=j.error_message,
        created_at=j.created_at.isoformat(),
        executive_summary=_stored(ExecutiveSummaryOut, j.executive_summary, j.id),
        fix_plan=_stored(FixPlanOut, j.fix_plan, j.id),
    )


@router.get("/modes", response_model=list[ScanModeOut])
async def list_scan_modes(current_user: CurrentUser):
    """The scan modes, and whether each can run on this deployment and plan."""
    budget = get_budget(settings.default_plan)
    out = []
    for spec in MODES.values():
        reason = unavailable_reason(spec, budget)
        out.append(ScanModeOut(
            mode=spec.name, label=spec.label, description=spec.description,
            available=reason is None, reason=reason,
        ))
    return out


@router.post("", response_model=ScanJobOut, status_code=202)
async def create_scan(body: CreateScanRequest, current_user: CurrentUser, db: DBDep):
    job = await create_scan_job(
        db, body.repo_id, current_user.id, body.mode, body.branch, body.base_ref
    )
    return _job_out(job)


@router.get("/{scan_id}", response_model=ScanJobOut)
async def get_scan(scan_id: str, current_user: CurrentUser, db: DBDep):
    job = await get_scan_job(db, scan_id, current_user.id)
    return _job_out(job)


@router.post("/{scan_id}/cancel", response_model=ScanJobOut)
async def cancel_scan_job(scan_id: str, current_user: CurrentUser, db: DBDep):
    job = await cancel_scan(db, scan_id, current_user.id)
    return _job_out(job)


@router.get("/{scan_id}/findings", response_model=list[FindingOut])
async def get_findings(
    scan_id: str, current_user: CurrentUser, db: DBDep, include_suppressed: bool = False,
):
    """
    The scan's findings. Suppressed ones (including those the AI triage agent
    dismissed) are left out unless `include_suppressed` is set, so the agent's
    dismissals can always be reviewed.
    """
    findings = await list_findings(db, scan_id, current_user.id, include_suppressed=include_suppressed)
    return await _findings_out(db, scan_id, current_user.id, findings)


async def _findings_out(db, scan_id: str, user_id: str, findings: list) -> list[FindingOut]:
    """Findings of one scan, with their status and assignee."""
    if not findings:
        return []
    job = await get_scan_job(db, scan_id, user_id)
    views = await tracking_service.tracking_for(db, job.repo_id, job.repo.workspace_id, findings)
    return [_finding_out(f, views[f.id]) for f in findings]


class DismissRequest(BaseModel):
    # "false_positive": the scanner is wrong. "accepted_risk": it is right,
    # and the team has decided to live with it.
    kind: str = Field(pattern="^(false_positive|accepted_risk)$")
    reason: str | None = Field(default=None, max_length=2000)


class FindingChangeOut(BaseModel):
    """The finding as changed, and the scan rescored without (or with) it."""

    finding: FindingOut
    scan: ScanJobOut


@router.post("/{scan_id}/findings/{finding_id}/dismiss", response_model=FindingChangeOut)
async def dismiss_finding(
    scan_id: str, finding_id: str, body: DismissRequest, current_user: CurrentUser, db: DBDep,
):
    """
    Dismiss a finding. It leaves the score now, and matching findings (same
    rule, title and file) are dismissed in every later scan of the repository.
    """
    job, finding = await suppression_service.suppress(
        db, scan_id, finding_id, current_user, body.kind, body.reason,
    )
    [out] = await _findings_out(db, scan_id, current_user.id, [finding])
    return FindingChangeOut(finding=out, scan=_job_out(job))


@router.delete("/{scan_id}/findings/{finding_id}/dismiss", response_model=FindingChangeOut)
async def restore_finding(scan_id: str, finding_id: str, current_user: CurrentUser, db: DBDep):
    """Count a dismissed finding again, including one the AI triage agent dismissed."""
    job, finding = await suppression_service.restore(db, scan_id, finding_id, current_user)
    [out] = await _findings_out(db, scan_id, current_user.id, [finding])
    return FindingChangeOut(finding=out, scan=_job_out(job))


class TrackingRequest(BaseModel):
    """Leave a field out to keep it. `assignee_id: null` unassigns."""

    status: str | None = Field(default=None, pattern="^(open|in_progress|fixed)$")
    assignee_id: str | None = Field(default=None, max_length=36)


@router.patch("/{scan_id}/findings/{finding_id}/tracking", response_model=FindingOut)
async def update_finding_tracking(
    scan_id: str, finding_id: str, body: TrackingRequest, current_user: CurrentUser, db: DBDep,
):
    """
    Assign a finding to a workspace member, or move it to open, in progress or
    fixed. Kept for the repository, so the same finding in later scans keeps
    it. A finding marked fixed that a later scan of the default branch still
    reports goes back to open, with `status_reopened` set.
    """
    assignee = body.assignee_id if "assignee_id" in body.model_fields_set else tracking_service.UNSET
    job, finding, view = await tracking_service.update(
        db, scan_id, finding_id, current_user, status=body.status, assignee_id=assignee,
    )
    return _finding_out(finding, view)


class FixAttemptOut(BaseModel):
    """One "Fix with AI" request, and the pull request it opened, if it did."""

    id: str
    finding_id: str
    # "queued", "running", "succeeded" (a pull request was opened) or "failed".
    status: str
    # "verified": the scanners no longer report it, and report nothing new.
    # "partial": nothing new, but only the AI triage agent had seen the finding.
    verification: str | None
    base_branch: str
    branch: str | None
    pr_number: int | None
    pr_url: str | None
    summary: str | None
    # Unified diff, credentials masked. For showing, not for applying.
    diff: str | None
    error_message: str | None
    created_at: str
    finished_at: str | None


def _fix_out(a) -> FixAttemptOut:
    return FixAttemptOut(
        id=a.id, finding_id=a.finding_id, status=a.status, verification=a.verification,
        base_branch=a.base_branch, branch=a.head_branch, pr_number=a.pr_number, pr_url=a.pr_url,
        summary=a.summary, diff=a.diff, error_message=a.error_message,
        created_at=a.created_at.isoformat(),
        finished_at=a.finished_at.isoformat() if a.finished_at else None,
    )


@router.post("/{scan_id}/findings/{finding_id}/fix", response_model=FixAttemptOut, status_code=202)
async def fix_finding(scan_id: str, finding_id: str, current_user: CurrentUser, db: DBDep):
    """
    Have the AI write a fix for this finding and open a pull request with it.
    Runs in the worker; poll `GET /scans/{id}/fixes`. Nothing is ever merged.
    """
    return _fix_out(await fix_service.request_fix(db, scan_id, finding_id, current_user.id))


@router.get("/{scan_id}/fixes", response_model=list[FixAttemptOut])
async def list_scan_fixes(scan_id: str, current_user: CurrentUser, db: DBDep):
    """The scan's fix attempts, newest first."""
    return [_fix_out(a) for a in await fix_service.list_fixes(db, scan_id, current_user.id)]


class ScanComparisonOut(BaseModel):
    scan: ScanJobOut
    # Null when there is nothing earlier to compare with (everything is new).
    baseline: ScanJobOut | None
    new: list[FindingOut]
    fixed: list[FindingOut]
    unchanged: int
    # This scan's score minus the baseline's; null without a baseline or score.
    # Only meaningful when both scores share a score_version.
    score_delta: int | None


@router.get("/{scan_id}/compare", response_model=ScanComparisonOut)
async def compare_with_earlier_scan(
    scan_id: str, current_user: CurrentUser, db: DBDep, against: str | None = None,
):
    """
    What changed since an earlier scan: findings that are `new`, ones that are
    `fixed` (in the baseline, gone now) and a count of `unchanged`. The baseline
    is `against` (a scan id of the same repository) or, by default, the previous
    finished scan of the same branch. Dismissed findings count in neither list.
    """
    c = await compare_scan(db, scan_id, current_user.id, against)
    delta = None
    if c.baseline and c.job.risk_score is not None and c.baseline.risk_score is not None:
        delta = c.job.risk_score - c.baseline.risk_score
    return ScanComparisonOut(
        scan=_job_out(c.job),
        baseline=_job_out(c.baseline) if c.baseline else None,
        new=await _findings_out(db, c.job.id, current_user.id, c.new),
        # Same repository, so the scan id only picks the repository.
        fixed=await _findings_out(db, c.job.id, current_user.id, c.fixed),
        unchanged=c.unchanged,
        score_delta=delta,
    )


@router.get("/{scan_id}/architecture")
async def get_architecture(scan_id: str, current_user: CurrentUser, db: DBDep):
    """
    The architecture map ArchLens built for this scan:
    `{scan_id, archlens_version, model}`, where `model` is ArchLens's model
    (`meta, services, groups, nodes, links, flows, findings, rules`) with paths
    relative to the repository. Findings point into it by `arch_node_id`.
    404 when the scan has no map.
    """
    from fastapi.responses import Response

    arch = await get_scan_architecture(db, scan_id, current_user.id)
    # The model is stored as JSON text; it is sent as is rather than parsed and
    # serialised again (it can be a few megabytes).
    head = json.dumps({"scan_id": arch.scan_job_id, "archlens_version": arch.archlens_version})
    return Response(
        content=head[:-1] + ', "model": ' + arch.model + "}",
        media_type="application/json",
        headers={"Cache-Control": "private, no-store"},
    )


@router.get("/{scan_id}/report")
async def download_report(scan_id: str, current_user: CurrentUser, db: DBDep):
    """
    The PDF report, rendered now from the scan and its findings.

    Nothing is read from disk. The worker and the API are separate services
    with separate filesystems, so a file the worker wrote is not a file the API
    can serve -- which is why this endpoint returned "PDF file not found on
    disk." for every scan until 22.09.2026. See app/services/report_service.py.
    """
    from fastapi.responses import RedirectResponse, Response

    from app.services.report_service import render_pdf_for_scan
    from app.services.storage_service import get_pdf_download_url, is_s3_backend

    job = await get_scan_job(db, scan_id, current_user.id)
    if job.status != ScanStatus.SUCCEEDED:
        raise NotFoundError(
            f"This scan has not produced a report: its status is '{job.status}'."
        )
    activity_service.record(
        db, job.repo.workspace_id, "scan.report_downloaded", user=current_user,
        target_type="repo", target_id=job.repo_id, target_name=job.repo.full_name,
        details={"scan_id": job.id},
    )
    # A redirect hands out the file before the request ends; keep the record.
    await db.commit()

    # When object storage is configured the worker has already uploaded a copy;
    # hand out a short-lived presigned URL rather than re-rendering.
    if is_s3_backend() and job.pdf_path:
        return RedirectResponse(url=await get_pdf_download_url(job.pdf_path), status_code=302)

    pdf_bytes = await render_pdf_for_scan(db, scan_id)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="vemirix-report-{scan_id[:8]}.pdf"',
            # Derived from data that can change (a suppressed finding, a
            # rescored job), so it must not be cached by an intermediary.
            "Cache-Control": "private, no-store",
        },
    )
