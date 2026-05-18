"""
AI task: Fix plan generation.

Purpose:
- Produces an ordered remediation plan from all findings.
- Each step targets one or more related findings with a verification checklist.
"""
from __future__ import annotations

from app.ai.providers.base import LLMProvider
from app.ai.providers.schemas import FixPlan
from app.ai.tasks.common import SYSTEM_SECURITY_ANALYST, format_findings_for_prompt
from app.scanners.normalize import CanonicalFinding


async def generate_fix_plan(
    findings: list[CanonicalFinding],
    provider: LLMProvider,
    model_profile: str = "balanced",
) -> tuple[FixPlan, int, int]:
    """Generate an ordered fix plan for all findings.

    Returns:
        (FixPlan, prompt_tokens, completion_tokens)
    """
    findings_text = format_findings_for_prompt(findings)

    prompt = (
        "Below are the security findings from a repository scan, ordered by severity.\n\n"
        f"{findings_text}\n\n"
        "Create a prioritized fix plan. "
        "Group related findings into logical steps. "
        "Order steps by urgency (critical issues first). "
        "Each step must include a concrete action and a way to verify it was done correctly. "
        "Do not include steps that are not grounded in the findings above."
    )

    return await provider.generate_json(
        system=SYSTEM_SECURITY_ANALYST,
        prompt=prompt,
        schema=FixPlan,
        model_profile=model_profile,
    )
