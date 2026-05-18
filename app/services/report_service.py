"""
Report generation service.

Purpose:
- Assembles report data from a completed scan job.
- Renders the HTML template and converts it to PDF using WeasyPrint.
"""
from __future__ import annotations

import json
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload
from sqlalchemy import select

from app.core.config import settings
from app.core.errors import NotFoundError, ScanError
from app.core.logging import get_logger
from app.models.scan_job import ScanJob, ScanStatus

logger = get_logger(__name__)

_TEMPLATES_DIR = Path(__file__).parent.parent / "templates"

_jinja_env = Environment(
    loader=FileSystemLoader(str(_TEMPLATES_DIR)),
    autoescape=select_autoescape(["html"]),
)


async def get_scan_with_findings(db: AsyncSession, job_id: str) -> ScanJob:
    job = await db.scalar(
        select(ScanJob)
        .where(ScanJob.id == job_id)
        .options(selectinload(ScanJob.findings), selectinload(ScanJob.repo))
    )
    if not job:
        raise NotFoundError("Scan job not found.")
    return job


def build_report_context(job: ScanJob) -> dict:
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

    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    sorted_findings = sorted(findings, key=lambda f: severity_order.get(f.severity, 5))

    return {
        "repo_name": job.repo.full_name if job.repo else "Unknown Repository",
        "scan_id": job.id,
        "risk_score": job.risk_score or 0,
        "risk_label": _risk_label(job.risk_score or 0),
        "commit_hash": job.commit_hash,
        "branch": job.branch,
        "finished_at": job.finished_at,
        "findings": sorted_findings,
        "findings_count": len(sorted_findings),
        "critical_count": sum(1 for f in sorted_findings if f.severity == "critical"),
        "high_count": sum(1 for f in sorted_findings if f.severity == "high"),
        "medium_count": sum(1 for f in sorted_findings if f.severity == "medium"),
        "low_count": sum(1 for f in sorted_findings if f.severity == "low"),
        "executive_summary": exec_summary,
        "fix_plan": fix_plan,
        "app_name": "Vemirix",
    }


def _risk_label(score: int) -> str:
    if score >= 80:
        return "Critical"
    if score >= 60:
        return "High"
    if score >= 40:
        return "Moderate"
    if score >= 20:
        return "Low"
    return "Minimal"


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
