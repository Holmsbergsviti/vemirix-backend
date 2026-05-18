"""
Shared schemas and validation helpers for provider outputs.

Purpose:
- Defines Pydantic models for common AI task outputs (JSON shapes).
- Validates model responses and triggers controlled retries when invalid.
"""
from __future__ import annotations

from pydantic import BaseModel, Field


class FindingExplanation(BaseModel):
    """AI explanation for a single finding."""
    why_it_matters: str = Field(description="1-3 sentences explaining the real-world risk.")
    attack_scenario: str = Field(description="Concrete example of how this could be exploited.")
    developer_context: str = Field(description="Framework-specific or context-aware fix guidance.")
    confidence_note: str | None = Field(
        default=None,
        description="Optional note if confidence is not high (e.g. possible false positive).",
    )


class FixStep(BaseModel):
    """A single ordered step in the fix plan."""
    order: int
    title: str
    finding_titles: list[str] = Field(description="Which findings this step addresses.")
    action: str = Field(description="Specific, actionable instruction.")
    verification: str = Field(description="How to verify the fix was applied correctly.")
    priority: str = Field(description="immediate | short_term | long_term")


class FixPlan(BaseModel):
    """Ordered remediation plan for all findings."""
    steps: list[FixStep]
    summary: str = Field(description="1-2 sentence overview of the fix strategy.")


class ExecSummaryOutput(BaseModel):
    """Executive summary for the PDF report header."""
    overview: str = Field(description="2-3 sentence security posture overview for a non-technical reader.")
    top_risks: list[str] = Field(
        description="Top 3–5 risks as concise bullet strings.",
        max_length=5,
    )
    immediate_actions: list[str] = Field(
        description="What must be fixed before next production deploy.",
        max_length=3,
    )
    positive_notes: list[str] = Field(
        default_factory=list,
        description="Optional: anything done well security-wise.",
    )
