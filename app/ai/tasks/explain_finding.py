"""
AI task: Per-finding explanation generation.

Purpose:
- Explains why a finding matters in developer-friendly language.
- Provides a concrete attack scenario and framework-specific fix context.
"""
from __future__ import annotations

from app.ai.providers.base import LLMProvider
from app.ai.providers.schemas import FindingExplanation
from app.ai.tasks.common import SYSTEM_SECURITY_ANALYST, sanitize_for_prompt
from app.scanners.normalize import CanonicalFinding


async def explain_finding(
    finding: CanonicalFinding,
    provider: LLMProvider,
    model_profile: str = "fast",
) -> tuple[FindingExplanation, int, int]:
    """Generate a developer-friendly explanation for a single finding.

    Returns:
        (FindingExplanation, prompt_tokens, completion_tokens)
    """
    evidence = sanitize_for_prompt(finding.evidence or "") if finding.evidence else "No evidence snippet available."
    location = finding.file_path or "unknown location"
    if finding.line_start:
        location += f" line {finding.line_start}"

    prompt = (
        f"Finding: {finding.title}\n"
        f"Severity: {finding.severity} | Confidence: {finding.confidence:.0%}\n"
        f"Category: {finding.category}\n"
        f"Location: {location}\n"
        f"Evidence: {evidence[:400]}\n"
        + (f"CVE: {finding.cve_id}\n" if finding.cve_id else "")
        + (f"CVSS: {finding.cvss_score}\n" if finding.cvss_score else "")
        + "\n"
        "Explain this finding in developer-friendly language. "
        "Provide a concrete attack scenario and actionable fix guidance."
    )

    return await provider.generate_json(
        system=SYSTEM_SECURITY_ANALYST,
        prompt=prompt,
        schema=FindingExplanation,
        model_profile=model_profile,
    )
