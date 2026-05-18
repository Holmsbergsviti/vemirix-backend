"""
AI task: Executive summary generation.

Purpose:
- Produces a short summary for the PDF report and UI.
- Audience: engineering leads, CTOs, managers.
"""
from __future__ import annotations

from app.ai.providers.base import LLMProvider
from app.ai.providers.schemas import ExecSummaryOutput
from app.ai.risk_score import RiskBreakdown
from app.ai.tasks.common import SYSTEM_SECURITY_ANALYST, format_findings_for_prompt
from app.scanners.normalize import CanonicalFinding


async def generate_executive_summary(
    findings: list[CanonicalFinding],
    breakdown: RiskBreakdown,
    provider: LLMProvider,
    repo_name: str = "the repository",
    model_profile: str = "balanced",
) -> tuple[ExecSummaryOutput, int, int]:
    """Generate an executive summary for the security report.

    Returns:
        (ExecSummaryOutput, prompt_tokens, completion_tokens)
    """
    findings_text = format_findings_for_prompt(findings)

    prompt = (
        f"You are reviewing the security scan results for: {repo_name}\n\n"
        f"Risk Score: {breakdown.score}/100 ({breakdown.label})\n"
        f"Findings: {breakdown.critical_count} critical, {breakdown.high_count} high, "
        f"{breakdown.medium_count} medium, {breakdown.low_count} low\n\n"
        f"Top findings:\n{findings_text}\n\n"
        "Write an executive summary for this security report. "
        "Be factual, concise, and credible. "
        "Do not speculate beyond the evidence provided."
    )

    return await provider.generate_json(
        system=SYSTEM_SECURITY_ANALYST,
        prompt=prompt,
        schema=ExecSummaryOutput,
        model_profile=model_profile,
    )
