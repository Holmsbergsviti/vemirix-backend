"""
Agent service: what an outside AI agent can do with Vemirix.

Purpose:
- One implementation behind both agent surfaces: the REST endpoints under
  /api/v1/agent and the MCP server at /mcp. They differ only in transport.
- Shapes results for a model's context window: severity-sorted, filterable,
  paginated findings, and a compact scan summary.

Every function takes an AgentPrincipal and confines itself to the key's
workspace. The scan service still does its own membership checks with the
key's owner, so a key can never reach further than the person who made it.
Anything outside the workspace answers "not found", never "forbidden", so a key
cannot be used to probe for ids elsewhere.
"""
from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta

from pydantic import BaseModel, SerializeAsAny
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.config import settings
from app.core.errors import NotFoundError, ValidationError
from app.core.modes import MODES, unavailable_reason
from app.core.plans import get_budget
from app.models.api_key import ApiKeyScope
from app.models.finding import Finding
from app.models.repo import Repo
from app.models.scan_architecture import ScanArchitecture
from app.models.scan_job import ScanJob, ScanStatus
from app.scanners.architecture import describe_reach, summary
from app.services import scan_service, suppression_service
from app.services.api_key_service import AgentPrincipal
from app.services.repo_service import layout_key

SEVERITIES = ("critical", "high", "medium", "low", "info")
_SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}
CATEGORIES = ("secrets", "dependencies", "sast", "configuration", "auth", "logic", "other")
TERMINAL_STATUSES = (ScanStatus.SUCCEEDED, ScanStatus.FAILED, ScanStatus.CANCELLED)

MAX_PAGE = 100
# Long-poll cap for get_scan(wait_seconds=...). Below common proxy timeouts,
# and short enough that a held DB connection is not a problem.
MAX_WAIT_SECONDS = 25
_POLL_INTERVAL = 2.0


# ── Output shapes ──────────────────────────────────────────────────────────


class AgentWorkspace(BaseModel):
    id: str
    name: str
    slug: str


class AgentWhoAmI(BaseModel):
    key_id: str
    key_name: str
    key_prefix: str
    scopes: list[str]
    expires_at: str | None
    user_id: str
    user_email: str | None
    role: str
    workspace: AgentWorkspace


class AgentRepo(BaseModel):
    id: str
    full_name: str
    default_branch: str
    is_private: bool
    description: str | None
    deployed_url: str | None
    last_scanned_at: str | None
    # The workspace's own filing of the repository, so an agent can work on
    # "the payments group" or "the pinned ones" the way the team says it.
    pinned: bool = False
    group: str | None = None


class AgentScanMode(BaseModel):
    mode: str
    label: str
    description: str
    available: bool
    reason: str | None


class AgentScan(BaseModel):
    id: str
    repo_id: str
    repo_full_name: str | None
    status: str
    # True once the scan will not change again: succeeded, failed or cancelled.
    done: bool
    mode: str
    branch: str | None
    base_ref: str | None
    commit_hash: str | None
    risk_score: int | None
    score_version: int | None
    findings_count: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    info_count: int
    error_message: str | None
    created_at: str
    started_at: str | None
    finished_at: str | None
    # Set when an API key started the scan.
    api_key_id: str | None
    # Where a person can look at it.
    web_url: str


class AgentFinding(BaseModel):
    id: str
    scan_id: str
    severity: str
    category: str
    confidence: float
    title: str
    file_path: str | None
    line_start: int | None
    line_end: int | None
    cve_id: str | None
    cvss_score: float | None
    agent_verdict: str | None
    suppressed: bool
    fingerprint: str
    # Where it sits on the scan's architecture map: component id (has ':') or service id.
    arch_node_id: str | None = None


class AgentFindingDetail(AgentFinding):
    description: str
    evidence: str | None
    remediation: str | None
    commit_sha: str | None
    ai_explanation: str | None
    ai_fix_step: str | None
    agent_rationale: str | None
    agent_reported: bool
    suppressed_reason: str | None


class AgentFindingPage(BaseModel):
    # AgentFindingDetail items when detail=true.
    items: list[SerializeAsAny[AgentFinding]]
    total: int
    limit: int
    offset: int
    # Pass as `offset` for the next page; null on the last page.
    next_offset: int | None


class AgentFindingChange(BaseModel):
    """A finding after a dismiss or restore, and its scan rescored."""

    finding: AgentFindingDetail
    scan: AgentScan


class AgentScanSummary(BaseModel):
    scan: AgentScan
    # Count of non-suppressed findings by category.
    by_category: dict[str, int]
    # The most severe findings, at most 10, with locations: enough for an
    # agent to decide where to look without paging through everything.
    top_findings: list[AgentFinding]
    suppressed_count: int
    executive_summary: str | None
    fix_plan: str | None


class AgentArchitecture(BaseModel):
    scan_id: str
    archlens_version: str | None
    # Services with their folder and stack.
    services: list[dict]
    components: int
    unused_components: int
    # Entry points by kind ("HTTP route": ["POST /pay", ...]).
    entry_points: dict[str, list[str]]
    # Databases, queues, outside systems, mail servers, identity providers.
    external: list[dict]
    # The components holding the most open findings (id, name, kind, file, findings).
    components_with_findings: list[dict]
    # Set when a file was asked about: the component it is in and what reaches it.
    reach: str | None = None


# ── Mapping ────────────────────────────────────────────────────────────────


def _iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt else None


def web_url_for_scan(scan_id: str) -> str:
    return f"{settings.frontend_url.rstrip('/')}/app/scans/{scan_id}"


def scan_out(job: ScanJob) -> AgentScan:
    repo = job.__dict__.get("repo")  # only if already loaded; never lazy-load in async
    return AgentScan(
        id=job.id, repo_id=job.repo_id, repo_full_name=repo.full_name if repo else None,
        status=job.status, done=job.status in TERMINAL_STATUSES, mode=job.mode,
        branch=job.branch, base_ref=job.base_ref, commit_hash=job.commit_hash,
        risk_score=job.risk_score, score_version=job.score_version,
        findings_count=job.findings_count, critical_count=job.critical_count,
        high_count=job.high_count, medium_count=job.medium_count,
        low_count=job.low_count, info_count=job.info_count,
        error_message=job.error_message,
        created_at=_iso(job.created_at) or "", started_at=_iso(job.started_at),
        finished_at=_iso(job.finished_at), api_key_id=job.api_key_id,
        web_url=web_url_for_scan(job.id),
    )


def finding_out(f: Finding) -> AgentFinding:
    return AgentFinding(
        id=f.id, scan_id=f.scan_job_id, severity=f.severity, category=f.category,
        confidence=f.confidence, title=f.title, file_path=f.file_path,
        line_start=f.line_start, line_end=f.line_end, cve_id=f.cve_id,
        cvss_score=f.cvss_score, agent_verdict=f.agent_verdict,
        suppressed=f.suppressed, fingerprint=f.fingerprint, arch_node_id=f.arch_node_id,
    )


def finding_detail_out(f: Finding) -> AgentFindingDetail:
    return AgentFindingDetail(
        **finding_out(f).model_dump(),
        description=f.description, evidence=f.evidence, remediation=f.remediation,
        commit_sha=f.commit_sha, ai_explanation=f.ai_explanation, ai_fix_step=f.ai_fix_step,
        agent_rationale=f.agent_rationale, agent_reported=f.agent_reported,
        suppressed_reason=f.suppressed_reason,
    )


def repo_out(r: Repo) -> AgentRepo:
    return AgentRepo(
        id=r.id, full_name=r.full_name, default_branch=r.default_branch,
        is_private=r.is_private, description=r.description, deployed_url=r.deployed_url,
        last_scanned_at=_iso(r.last_scanned_at),
        pinned=bool(r.pinned), group=r.group_name,
    )


def _sort_key(f: Finding) -> tuple:
    return (_SEVERITY_RANK.get(f.severity, 99), -(f.confidence or 0), f.file_path or "", f.line_start or 0)


# ── Lookups confined to the key's workspace ────────────────────────────────


async def resolve_repo(db: AsyncSession, p: AgentPrincipal, repo: str) -> Repo:
    """A repository by Vemirix id or by GitHub "owner/name", in the key's workspace."""
    ref = (repo or "").strip()
    if not ref:
        raise ValidationError("Name a repository: its id, or 'owner/name'.")
    base = select(Repo).where(Repo.workspace_id == p.workspace_id, Repo.is_active.is_(True))
    if "/" in ref:
        found = await db.scalar(base.where(func.lower(Repo.full_name) == ref.lower()))
    else:
        found = await db.scalar(base.where(Repo.id == ref))
    if not found:
        raise NotFoundError(
            f"No repository {ref!r} is connected to this workspace. "
            "Call list_repos to see the ones that are."
        )
    return found


async def _load_scan(db: AsyncSession, p: AgentPrincipal, scan_id: str) -> ScanJob:
    job = await db.scalar(
        select(ScanJob).where(ScanJob.id == scan_id).options(selectinload(ScanJob.repo))
    )
    if not job or job.repo is None or job.repo.workspace_id != p.workspace_id:
        raise NotFoundError("Scan not found.")
    return job


async def _load_finding(db: AsyncSession, p: AgentPrincipal, finding_id: str) -> Finding:
    f = await db.scalar(
        select(Finding).where(Finding.id == finding_id).options(
            selectinload(Finding.scan_job).selectinload(ScanJob.repo)
        )
    )
    if not f or f.scan_job.repo is None or f.scan_job.repo.workspace_id != p.workspace_id:
        raise NotFoundError("Finding not found.")
    return f


# ── Operations ─────────────────────────────────────────────────────────────


def whoami(p: AgentPrincipal) -> AgentWhoAmI:
    return AgentWhoAmI(
        key_id=p.key.id, key_name=p.key.name, key_prefix=p.key.prefix,
        scopes=sorted(p.key.scope_set), expires_at=_iso(p.key.expires_at),
        user_id=p.user.id, user_email=p.user.email, role=p.role,
        workspace=AgentWorkspace(id=p.workspace.id, name=p.workspace.name, slug=p.workspace.slug),
    )


async def list_repos(db: AsyncSession, p: AgentPrincipal) -> list[AgentRepo]:
    p.require(ApiKeyScope.READ)
    result = await db.execute(
        select(Repo)
        .where(Repo.workspace_id == p.workspace_id, Repo.is_active.is_(True))
    )
    return [repo_out(r) for r in sorted(result.scalars().all(), key=layout_key)]


def list_modes(p: AgentPrincipal) -> list[AgentScanMode]:
    budget = get_budget(settings.default_plan)
    out = []
    for spec in MODES.values():
        reason = unavailable_reason(spec, budget)
        out.append(AgentScanMode(
            mode=spec.name, label=spec.label, description=spec.description,
            available=reason is None, reason=reason,
        ))
    return out


async def start_scan(
    db: AsyncSession,
    p: AgentPrincipal,
    repo: str,
    mode: str = "standard",
    branch: str | None = None,
    base_ref: str | None = None,
) -> AgentScan:
    p.require(ApiKeyScope.SCAN)
    target = await resolve_repo(db, p, repo)
    job = await scan_service.create_scan_job(
        db, target.id, p.user.id, mode or "standard", branch or None, base_ref or None,
        api_key_id=p.key.id,
    )
    out = scan_out(job)
    out.repo_full_name = target.full_name
    return out


async def get_scan(
    db: AsyncSession, p: AgentPrincipal, scan_id: str, wait_seconds: int = 0
) -> AgentScan:
    """
    The scan's current state. With `wait_seconds`, holds the request until the
    scan is done or the time is up, whichever comes first, so an agent without
    a sleep tool does not burn turns polling.
    """
    p.require(ApiKeyScope.READ)
    job = await _load_scan(db, p, scan_id)
    wait = max(0, min(int(wait_seconds or 0), MAX_WAIT_SECONDS))
    deadline = datetime.now(UTC) + timedelta(seconds=wait)
    while job.status not in TERMINAL_STATUSES and datetime.now(UTC) < deadline:
        await asyncio.sleep(_POLL_INTERVAL)
        await db.refresh(job)
    return scan_out(job)


async def list_scans(
    db: AsyncSession, p: AgentPrincipal, repo: str | None = None, limit: int = 20
) -> list[AgentScan]:
    p.require(ApiKeyScope.READ)
    limit = max(1, min(int(limit or 20), MAX_PAGE))
    q = (
        select(ScanJob)
        .join(Repo, ScanJob.repo_id == Repo.id)
        .where(Repo.workspace_id == p.workspace_id)
        .options(selectinload(ScanJob.repo))
    )
    if repo:
        target = await resolve_repo(db, p, repo)
        q = q.where(ScanJob.repo_id == target.id)
    result = await db.execute(q.order_by(ScanJob.created_at.desc()).limit(limit))
    return [scan_out(j) for j in result.scalars().all()]


async def cancel_scan(db: AsyncSession, p: AgentPrincipal, scan_id: str) -> AgentScan:
    p.require(ApiKeyScope.SCAN)
    await _load_scan(db, p, scan_id)
    job = await scan_service.cancel_scan(db, scan_id, p.user.id, key=p.key)
    return scan_out(job)


def _validate_filter(value: str | None, allowed: tuple[str, ...], what: str) -> str | None:
    if value is None or value == "":
        return None
    v = value.strip().lower()
    if v not in allowed:
        raise ValidationError(f"{what} must be one of: {', '.join(allowed)}.")
    return v


async def list_findings(
    db: AsyncSession,
    p: AgentPrincipal,
    scan_id: str,
    min_severity: str | None = None,
    category: str | None = None,
    file_path: str | None = None,
    include_suppressed: bool = False,
    detail: bool = False,
    limit: int = 50,
    offset: int = 0,
) -> AgentFindingPage:
    """
    Findings, most severe first. `detail=False` returns the compact shape
    (location, severity, title) so a large scan fits a context window; fetch
    one in full with get_finding.
    """
    p.require(ApiKeyScope.READ)
    await _load_scan(db, p, scan_id)
    min_sev = _validate_filter(min_severity, SEVERITIES, "min_severity")
    cat = _validate_filter(category, CATEGORIES, "category")
    limit = max(1, min(int(limit or 50), MAX_PAGE))
    offset = max(0, int(offset or 0))

    q = select(Finding).where(Finding.scan_job_id == scan_id)
    if not include_suppressed:
        q = q.where(Finding.suppressed.is_(False))
    if min_sev:
        q = q.where(Finding.severity.in_(SEVERITIES[: _SEVERITY_RANK[min_sev] + 1]))
    if cat:
        q = q.where(Finding.category == cat)
    if file_path:
        q = q.where(Finding.file_path.startswith(file_path.strip().lstrip("./"), autoescape=True))
    rows = sorted((await db.execute(q)).scalars().all(), key=_sort_key)

    page = rows[offset: offset + limit]
    nxt = offset + limit if offset + limit < len(rows) else None
    items = [finding_detail_out(f) if detail else finding_out(f) for f in page]
    return AgentFindingPage(items=items, total=len(rows), limit=limit, offset=offset, next_offset=nxt)


async def get_finding(db: AsyncSession, p: AgentPrincipal, finding_id: str) -> AgentFindingDetail:
    p.require(ApiKeyScope.READ)
    return finding_detail_out(await _load_finding(db, p, finding_id))


async def dismiss_finding(
    db: AsyncSession, p: AgentPrincipal, finding_id: str, kind: str, reason: str | None = None,
) -> AgentFindingChange:
    """
    Dismiss a finding as a false positive or an accepted risk. Same effect as a
    person dismissing it in the app: it leaves the score, and matching findings
    in later scans of the repository are dismissed too. The shown reason names
    the key, so people can tell an agent's dismissals from their own.
    """
    p.require(ApiKeyScope.TRIAGE)
    kind = (kind or "").strip().lower()
    if kind not in suppression_service.KINDS:
        raise ValidationError(f"kind must be one of: {', '.join(suppression_service.KINDS)}.")
    reason = (reason or "").strip() or None
    if reason is None or len(reason) < 10:
        # People may dismiss without a reason; an agent may not. Its reason is
        # the only record of why a finding stopped counting.
        raise ValidationError("Give a reason (at least 10 characters) saying why.")
    f = await _load_finding(db, p, finding_id)
    job, finding = await suppression_service.suppress(
        db, f.scan_job_id, f.id, p.user, kind, reason[:2000], via=f"API key '{p.key.name}'",
        api_key=p.key,
    )
    return AgentFindingChange(finding=finding_detail_out(finding), scan=scan_out(job))


async def restore_finding(db: AsyncSession, p: AgentPrincipal, finding_id: str) -> AgentFindingChange:
    """Count a dismissed finding again, whoever dismissed it (a person, AI triage, a key)."""
    p.require(ApiKeyScope.TRIAGE)
    f = await _load_finding(db, p, finding_id)
    job, finding = await suppression_service.restore(db, f.scan_job_id, f.id, p.user, api_key=p.key)
    return AgentFindingChange(finding=finding_detail_out(finding), scan=scan_out(job))


async def scan_summary(db: AsyncSession, p: AgentPrincipal, scan_id: str) -> AgentScanSummary:
    p.require(ApiKeyScope.READ)
    job = await _load_scan(db, p, scan_id)
    findings = (
        await db.execute(select(Finding).where(Finding.scan_job_id == scan_id))
    ).scalars().all()
    live = sorted((f for f in findings if not f.suppressed), key=_sort_key)
    by_category: dict[str, int] = {}
    for f in live:
        by_category[f.category] = by_category.get(f.category, 0) + 1
    return AgentScanSummary(
        scan=scan_out(job),
        by_category=by_category,
        top_findings=[finding_out(f) for f in live[:10]],
        suppressed_count=len(findings) - len(live),
        executive_summary=job.executive_summary,
        fix_plan=job.fix_plan,
    )


async def scan_architecture(
    db: AsyncSession, p: AgentPrincipal, scan_id: str,
    file_path: str | None = None, line: int | None = None,
) -> AgentArchitecture:
    """
    A digest of the scan's architecture map (ArchLens): services, entry points,
    outside systems, and the components with the most open findings. With
    `file_path`, also which component that file is in and what reaches it.
    """
    p.require(ApiKeyScope.READ)
    job = await _load_scan(db, p, scan_id)
    arch = await db.scalar(select(ScanArchitecture).where(ScanArchitecture.scan_job_id == job.id))
    if arch is None:
        raise NotFoundError("This scan has no architecture map.")
    model = json.loads(arch.model)
    counts: dict[str, int] = {}
    rows = await db.execute(
        select(Finding.arch_node_id, func.count())
        .where(Finding.scan_job_id == job.id, Finding.suppressed.is_(False), Finding.arch_node_id.is_not(None))
        .group_by(Finding.arch_node_id)
    )
    for node_id, n in rows.all():
        counts[node_id] = n
    digest = summary(model, counts)
    return AgentArchitecture(
        scan_id=job.id, archlens_version=arch.archlens_version, **digest,
        reach=describe_reach(model, file_path, line) if file_path else None,
    )


async def report_scan(db: AsyncSession, p: AgentPrincipal, scan_id: str) -> ScanJob:
    """The job, checked, for the PDF endpoint."""
    p.require(ApiKeyScope.READ)
    job = await _load_scan(db, p, scan_id)
    if job.status != ScanStatus.SUCCEEDED:
        raise NotFoundError(f"This scan has not produced a report: its status is '{job.status}'.")
    return job
