"""
AI Engine — orchestrates all AI tasks for a scan.

Purpose:
- Runs executive summary, per-finding explanations, and fix plan generation.
- Records all AI usage for metering.
- Returns a complete AnalysisResult ready for report generation.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from app.ai.agent.triage import TriageAgent, TriageBudget, TriageStats
from app.ai.providers.router import get_provider
from app.ai.providers.schemas import ExecSummaryOutput, FindingExplanation, FixPlan
from app.ai.risk_score import RiskBreakdown, compute_risk_score
from app.ai.tasks.executive_summary import generate_executive_summary
from app.ai.tasks.explain_finding import explain_finding
from app.ai.tasks.generate_fix_plan import generate_fix_plan
from app.core.config import settings
from app.core.logging import get_logger
from app.scanners.base import IgnoreRules
from app.scanners.normalize import CanonicalFinding

logger = get_logger(__name__)


@dataclass
class UsageRecord:
    task_name: str
    provider: str
    model_profile: str
    prompt_tokens: int
    completion_tokens: int


@dataclass
class AnalysisResult:
    findings: list[CanonicalFinding]
    breakdown: RiskBreakdown
    executive_summary: ExecSummaryOutput | None
    explanations: dict[str, FindingExplanation]   # fingerprint → explanation
    fix_plan: FixPlan | None
    usage: list[UsageRecord] = field(default_factory=list)
    triage: TriageStats | None = None

    @property
    def active_findings(self) -> list[CanonicalFinding]:
        """Findings that count: everything not suppressed (by a user or by triage)."""
        return [f for f in self.findings if not f.suppressed]


class AIEngine:
    """Orchestrates all AI reasoning tasks for a completed scan."""

    def __init__(self, provider_name: str | None = None) -> None:
        self._model_profile = settings.ai_default_model_profile
        try:
            self._provider = get_provider(provider_name)
        except Exception as e:
            # No API key configured (or the client failed to initialize). AI is
            # optional: the scan still completes with scanner findings + a
            # deterministic risk score, just without AI-written narrative.
            logger.warning("AI provider unavailable; continuing without AI", error=str(e))
            self._provider = None

    async def run(
        self,
        findings: list[CanonicalFinding],
        repo_name: str = "the repository",
        repo_path: Path | None = None,
        ignore: IgnoreRules | None = None,
        use_ai: bool = True,
        architecture: dict | None = None,
    ) -> AnalysisResult:
        """Run all AI tasks and return the full analysis result.

        `findings` may come back longer than it went in (issues the triage
        agent found) and with some suppressed (findings it dismissed).

        `use_ai=False` (every mode but deep) skips every model call and returns
        the scanner findings with the deterministic risk score.
        """
        usage: list[UsageRecord] = []
        provider = self._provider if use_ai else None

        # 0. Triage: needs the checkout, so only when the caller passes one.
        triage = None
        if provider is not None and repo_path is not None and settings.ai_triage_enabled:
            profile = settings.ai_triage_model_profile
            try:
                agent = TriageAgent(
                    provider, model_profile=profile,
                    budget=TriageBudget(max_tokens=settings.ai_triage_max_tokens),
                )
                result = await agent.run(repo_path, findings, ignore=ignore, architecture=architecture)
                findings, triage = result.findings, result.stats
                if triage.steps:
                    usage.append(UsageRecord(
                        "ai_triage", provider.name, profile,
                        triage.prompt_tokens, triage.completion_tokens,
                    ))
            except Exception as e:
                # Never lose the scan to the agent: scanner findings stand as they are.
                logger.error("AI triage failed", error=str(e))

        # Everything after this sees only findings that count.
        active = [f for f in findings if not f.suppressed]

        # 1. Compute risk score (deterministic, no AI call)
        breakdown = compute_risk_score(active)
        logger.info("Risk score computed", score=breakdown.score, label=breakdown.label)

        # No AI provider configured — return scanner-only result.
        if provider is None:
            return AnalysisResult(
                findings=findings,
                breakdown=breakdown,
                executive_summary=None,
                explanations={},
                fix_plan=None,
                usage=usage,
            )

        # 2. Executive summary
        exec_summary = None
        try:
            exec_summary, pt, ct = await generate_executive_summary(
                findings=active,
                breakdown=breakdown,
                provider=provider,
                repo_name=repo_name,
                model_profile=self._model_profile,
            )
            usage.append(UsageRecord("executive_summary", provider.name, self._model_profile, pt, ct))
            logger.info("Executive summary generated")
        except Exception as e:
            logger.error("Executive summary failed", error=str(e))

        # 3. Per-finding explanations (only for critical + high, max 10)
        explanations: dict[str, FindingExplanation] = {}
        priority_findings = [f for f in active if f.severity in ("critical", "high")][:10]
        for finding in priority_findings:
            try:
                explanation, pt, ct = await explain_finding(
                    finding=finding,
                    provider=provider,
                    model_profile="fast",
                )
                explanations[finding.fingerprint] = explanation
                usage.append(UsageRecord("explain_finding", provider.name, "fast", pt, ct))
            except Exception as e:
                logger.warning("Explanation failed for finding", title=finding.title, error=str(e))

        # 4. Fix plan
        fix_plan = None
        try:
            fix_plan, pt, ct = await generate_fix_plan(
                findings=active,
                provider=provider,
                model_profile=self._model_profile,
            )
            usage.append(UsageRecord("generate_fix_plan", provider.name, self._model_profile, pt, ct))
            logger.info("Fix plan generated", steps=len(fix_plan.steps))
        except Exception as e:
            logger.error("Fix plan generation failed", error=str(e))

        return AnalysisResult(
            findings=findings,
            breakdown=breakdown,
            executive_summary=exec_summary,
            explanations=explanations,
            fix_plan=fix_plan,
            usage=usage,
            triage=triage,
        )
