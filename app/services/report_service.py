"""
Report generation service.

Purpose:
- Assembles report data from a completed scan job.
- Renders the HTML template and converts it to PDF using WeasyPrint.

## Why reports are rendered on demand

A report is a pure function of a scan and its findings, both of which live in
Postgres. It used to be rendered by the worker at the end of every scan and
written to `clone_base_dir/reports/` -- the worker's own disk.

The API and the worker are separate services with separate filesystems, so the
API then looked for that file, did not find it, and returned "PDF file not
found on disk." for every scan ever run. Local storage cannot work across two
containers; it only ever worked on a laptop running both.

Rendering in the API when someone asks removes the problem rather than moving
it: nothing is stored, so nothing can be missing, lost to a redeploy, or stale
after a finding is suppressed. It costs about 0.75s of CPU per download, for a
paid-tier feature nobody downloads on most scans -- against rendering one on
*every* scan, downloaded or not.

Object storage stays supported: with `STORAGE_BACKEND=s3` the worker uploads a
copy and the API hands out a presigned URL, which is the right shape once
volume justifies it.
"""
from __future__ import annotations

import json
import re
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape
from markupsafe import Markup, escape
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.ai.risk_score import band_for_score, worst_severity
from app.core.errors import NotFoundError, ScanError
from app.core.logging import get_logger
from app.models.scan_job import ScanJob

logger = get_logger(__name__)

_TEMPLATES_DIR = Path(__file__).parent.parent / "templates"

_jinja_env = Environment(
    loader=FileSystemLoader(str(_TEMPLATES_DIR)),
    autoescape=select_autoescape(["html"]),
)

# Characters after which a path, identifier or URL may wrap.
_BREAK_AFTER = re.compile(r"([/\\._\-:=,&?])")


def _breakable(value: object) -> Markup:
    """
    Escape a path or code token and allow line breaks after separators.

    The old template wrapped long tokens with `word-break: break-all`, which
    also splits ordinary words mid-letter ("vulnerab|ility"). Prose now wraps
    only at spaces; tokens with no spaces (paths, keys, URLs) get a break
    opportunity after each separator so they wrap at a sensible point instead.
    """
    if value is None:
        return Markup("")
    # Split before escaping, so a break never lands inside "&lt;".
    pieces = _BREAK_AFTER.split(str(value))
    return Markup("").join(
        escape(p) + (Markup("<wbr>") if i % 2 else Markup("")) for i, p in enumerate(pieces)
    )


def _css_string(value: object) -> str:
    """Make a value safe inside a double-quoted CSS string (running headers)."""
    return re.sub(r'["\\<>\n\r]', "", str(value or ""))


_jinja_env.filters["breakable"] = _breakable
_jinja_env.filters["css_string"] = _css_string

_SEVERITIES = ("critical", "high", "medium", "low", "info")

# Plain-language headings for the "what kind of issue" breakdown.
_CATEGORY_LABELS = {
    "secrets": "Exposed secrets",
    "dependencies": "Vulnerable dependencies",
    "sast": "Code weaknesses",
    "configuration": "Configuration",
    "logic": "Business logic",
    "auth": "Authentication",
    "other": "Other",
}


def _duration(start: datetime | None, end: datetime | None) -> str | None:
    if not start or not end:
        return None
    seconds = int((end - start).total_seconds())
    if seconds < 0:
        return None
    minutes, seconds = divmod(seconds, 60)
    return f"{minutes} min {seconds:02d} s" if minutes else f"{seconds} s"


async def get_scan_with_findings(db: AsyncSession, job_id: str) -> ScanJob:
    job = await db.scalar(
        select(ScanJob)
        .where(ScanJob.id == job_id)
        .options(selectinload(ScanJob.findings), selectinload(ScanJob.repo))
    )
    if not job:
        raise NotFoundError("Scan job not found.")
    return job


async def get_architecture_model(db: AsyncSession, job_id: str) -> dict | None:
    """The scan's architecture map (ArchLens), or None when it has none."""
    from app.models.scan_architecture import ScanArchitecture

    raw = await db.scalar(select(ScanArchitecture.model).where(ScanArchitecture.scan_job_id == job_id))
    if not raw:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return None


def _architecture_context(model: dict | None, findings: list) -> dict | None:
    """The map's digest for the report: services, entry points, outside systems, hot spots."""
    if not model:
        return None
    from app.scanners.architecture import summary

    counts: dict[str, int] = {}
    for f in findings:
        if getattr(f, "arch_node_id", None):
            counts[f.arch_node_id] = counts.get(f.arch_node_id, 0) + 1
    d = summary(model, counts)
    d["entry_point_count"] = sum(len(v) for v in d["entry_points"].values())
    return d


def build_report_context(job: ScanJob, architecture: dict | None = None) -> dict:
    """Build the Jinja2 template context from a completed scan job."""
    findings = [f for f in job.findings if not f.suppressed]

    exec_summary = None
    if job.executive_summary:
        try:
            exec_summary = json.loads(job.executive_summary)
        except json.JSONDecodeError:
            pass

    fix_plan = None
    if job.fix_plan:
        try:
            fix_plan = json.loads(job.fix_plan)
        except json.JSONDecodeError:
            pass

    severity_order = {sev: i for i, sev in enumerate(_SEVERITIES)}
    sorted_findings = sorted(findings, key=lambda f: severity_order.get(f.severity, 5))

    categories = Counter(f.category for f in sorted_findings)
    repo = job.repo
    numbered = list(enumerate(sorted_findings, start=1))

    return {
        "repo_name": job.repo.full_name if job.repo else "Unknown Repository",
        "scan_id": job.id,
        "risk_score": job.risk_score or 0,
        "risk_label": band_for_score(job.risk_score or 0, worst_severity(f.severity for f in sorted_findings)),
        "commit_hash": job.commit_hash,
        "branch": job.branch,
        "finished_at": job.finished_at,
        "findings": sorted_findings,
        "findings_count": len(sorted_findings),
        "critical_count": sum(1 for f in sorted_findings if f.severity == "critical"),
        "high_count": sum(1 for f in sorted_findings if f.severity == "high"),
        "medium_count": sum(1 for f in sorted_findings if f.severity == "medium"),
        "low_count": sum(1 for f in sorted_findings if f.severity == "low"),
        "info_count": sum(1 for f in sorted_findings if f.severity == "info"),
        "category_counts": [
            (_CATEGORY_LABELS.get(cat, cat.capitalize()), n)
            for cat, n in categories.most_common()
        ],
        "category_labels": _CATEGORY_LABELS,
        # About the project: what was scanned, shown on the cover page.
        "repo_description": repo.description if repo else None,
        "repo_private": repo.is_private if repo else None,
        "default_branch": repo.default_branch if repo else None,
        "deployed_url": repo.deployed_url if repo else None,
        "scan_mode": job.mode,
        "started_at": job.started_at,
        "duration": _duration(job.started_at, job.finished_at),
        "generated_at": datetime.now(UTC),
        "executive_summary": exec_summary,
        "fix_plan": fix_plan,
        "architecture": _architecture_context(architecture, findings),
        # The layout of the first page and the finding cards (the ArchLens
        # report's shape): numbered findings grouped by severity, a table by
        # type and one by file, and the component each finding sits in.
        "numbered": numbered,
        "severity_groups": [
            (sev, [(n, f) for n, f in numbered if f.severity == sev])
            for sev in _SEVERITIES
            if any(f.severity == sev for f in sorted_findings)
        ],
        "by_type": _by_type(sorted_findings),
        "by_file": _by_file(sorted_findings),
        "component_names": _component_names(architecture),
        "app_name": "Vemirix",
    }


def _by_type(findings: list) -> list[dict]:
    """One row per kind of issue, worst first: label, worst severity, how many."""
    rank = {sev: i for i, sev in enumerate(_SEVERITIES)}
    rows: dict[str, dict] = {}
    for f in findings:
        row = rows.setdefault(f.category, {
            "label": _CATEGORY_LABELS.get(f.category, f.category.capitalize()),
            "worst": f.severity, "count": 0, "_by_sev": Counter(),
        })
        row["count"] += 1
        row["_by_sev"][f.severity] += 1
        if rank.get(f.severity, 9) < rank.get(row["worst"], 9):
            row["worst"] = f.severity
    for row in rows.values():
        # The split, worst first, so "Exposed secrets: high, 27" does not read as
        # 27 high when 25 of them are low.
        by_sev = row.pop("_by_sev")
        row["counts"] = [(s, by_sev[s]) for s in _SEVERITIES if by_sev[s]]
    return sorted(rows.values(), key=lambda r: (rank.get(r["worst"], 9), -r["count"]))


def _by_file(findings: list, limit: int = 12) -> dict:
    """Files with the most findings, each with its count per severity."""
    files: dict[str, Counter] = {}
    elsewhere = 0
    for f in findings:
        if not f.file_path:
            elsewhere += 1
            continue
        files.setdefault(f.file_path, Counter())[f.severity] += 1
    rank = {sev: i for i, sev in enumerate(_SEVERITIES)}
    ordered = sorted(
        files.items(),
        key=lambda kv: (min(rank.get(s, 9) for s in kv[1]), -sum(kv[1].values()), kv[0]),
    )
    return {
        "rows": [
            {"path": path, "counts": [(s, c[s]) for s in _SEVERITIES if c[s]]}
            for path, c in ordered[:limit]
        ],
        "more": max(0, len(ordered) - limit),
        "elsewhere": elsewhere,
    }


def _component_names(model: dict | None) -> dict[str, str]:
    """Map node id -> the name a reader knows it by ("InvoiceService")."""
    if not model:
        return {}
    names = {
        str(s.get("id")): str(s.get("name") or s.get("id"))
        for s in model.get("services") or []
        if s.get("id")
    }
    for n in model.get("nodes") or []:
        if n.get("id") and n.get("category") == "component":
            names[str(n["id"])] = str(n.get("label") or n.get("name") or n["id"])
    return names


# _risk_label used to live here as a third copy of the band thresholds, beside
# app/ai/risk_score.py and the frontend's severity.ts. Two copies is already one
# too many; it now calls the canonical one.


def render_pdf(context: dict) -> bytes:
    """Render the HTML report template and convert to PDF bytes."""
    try:
        from weasyprint import HTML
    except ImportError:
        raise ScanError("WeasyPrint is not installed. Cannot generate PDF.")

    template = _jinja_env.get_template("report.html")
    html_str = template.render(**context)

    pdf_bytes = HTML(string=html_str, base_url=str(_TEMPLATES_DIR)).write_pdf()
    logger.info("PDF rendered", scan_id=context.get("scan_id"), size_bytes=len(pdf_bytes))
    return pdf_bytes


async def render_pdf_for_scan(db: AsyncSession, scan_id: str) -> bytes:
    """
    Render a scan's report, now, from the database.

    WeasyPrint is synchronous and takes the better part of a second, so it runs
    in the default executor. Doing it inline would block the event loop for
    every other request on the worker process for that whole time.
    """
    import asyncio

    job = await get_scan_with_findings(db, scan_id)
    context = build_report_context(job, await get_architecture_model(db, scan_id))
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, render_pdf, context)
