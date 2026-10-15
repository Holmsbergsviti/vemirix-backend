"""
Scan modes: what a scan runs.

The plan (`app/core/plans.py`) caps how much a scan may consume; the mode
picks which stages run inside that cap. They are separate on purpose: a team
on a large plan still wants a ten-second check before a demo, and a mode never
grants more than the plan allows.

- quick:    secrets and dependencies in the current checkout. No history,
            no static analysis, no deployment check, no AI. Seconds.
- standard: every scanner: secrets, dependencies, static analysis, the git
            history window and the passive deployment check. No AI, so it
            costs no tokens. The default.
- deep:     standard plus the AI layer: the triage agent, explanations,
            executive summary and fix plan. Needs an AI provider and, unless
            that provider is a local model, a plan with an AI budget.
- pr:       secrets, dependencies and static analysis on a branch, reporting
            only the findings it introduces against its base branch. No
            history, no deployed site, no AI. A fast gate for a pull request.

- live:     standard plus active probing of the running site (DAST). Off by
            default behind a kill switch (`settings.live_scans_enabled`), and
            only ever against a domain whose ownership the workspace verified.

The old `aggressive` value is still rejected; live mode is `live`.
"""
from __future__ import annotations

from dataclasses import dataclass

from app.core.config import settings
from app.core.plans import ScanBudget


class ScanMode:
    QUICK = "quick"
    STANDARD = "standard"
    DEEP = "deep"
    PR = "pr"
    LIVE = "live"


@dataclass(frozen=True)
class ModeSpec:
    name: str
    label: str
    description: str
    sast: bool
    history: bool
    deployment: bool
    ai: bool
    # Scan the branch against a base and keep only the findings it introduces.
    diff_only: bool = False
    # Actively probe the running site (DAST), not just read it passively.
    # Gated by the live-scans kill switch and by domain ownership.
    active_web: bool = False


MODES: dict[str, ModeSpec] = {
    ScanMode.QUICK: ModeSpec(
        name=ScanMode.QUICK,
        label="Quick",
        description="Secrets and vulnerable dependencies in the current code. Seconds.",
        sast=False, history=False, deployment=False, ai=False,
    ),
    ScanMode.STANDARD: ModeSpec(
        name=ScanMode.STANDARD,
        label="Standard",
        description=(
            "Every scanner: secrets, dependencies, static analysis, git history "
            "and the deployed site. No AI."
        ),
        sast=True, history=True, deployment=True, ai=False,
    ),
    ScanMode.DEEP: ModeSpec(
        name=ScanMode.DEEP,
        label="Deep",
        description=(
            "Standard plus the AI agent: it checks which findings are exploitable, "
            "explains them and writes a fix plan. Slower, uses AI tokens."
        ),
        sast=True, history=True, deployment=True, ai=True,
    ),
    ScanMode.PR: ModeSpec(
        name=ScanMode.PR,
        label="Pull request",
        description=(
            "Secrets, dependencies and static analysis on a branch, reporting "
            "only the findings it introduces against its base. A fast PR gate."
        ),
        sast=True, history=False, deployment=False, ai=False, diff_only=True,
    ),
    ScanMode.LIVE: ModeSpec(
        name=ScanMode.LIVE,
        label="Live",
        description=(
            "Standard, plus active checks against the running site: it sends the "
            "site real requests to probe it. Only a domain you have verified, and "
            "only when live scans are turned on."
        ),
        sast=True, history=True, deployment=True, ai=False, active_web=True,
    ),
}

DEFAULT_MODE = ScanMode.STANDARD

# Values stored before modes existed. Both ran every scanner, so both read as
# standard; `aggressive` was never implemented.
LEGACY_MODES = {"safe": ScanMode.STANDARD, "aggressive": ScanMode.STANDARD}


def get_mode(name: str | None) -> ModeSpec:
    """Resolve a stored mode name, including pre-modes values, to its spec."""
    name = LEGACY_MODES.get(name or "", name or DEFAULT_MODE)
    return MODES.get(name, MODES[DEFAULT_MODE])


def ai_configured() -> bool:
    """Whether the configured AI provider can run without a call to find out."""
    provider = settings.ai_default_provider
    if provider == "ollama":
        return bool(settings.ollama_base_url)
    if provider == "anthropic":
        return bool(settings.anthropic_api_key)
    return bool(settings.openai_api_key)


def unavailable_reason(mode: ModeSpec, budget: ScanBudget) -> str | None:
    """Why `mode` cannot run under `budget` on this deployment, or None if it can."""
    if mode.active_web and not settings.live_scans_enabled:
        return "Live scans are turned off on this server."
    if not mode.ai:
        return None
    if not ai_configured():
        return "Deep scans need an AI provider, and none is configured on this server."
    # A local model costs nothing per token, so the plan's AI budget, which
    # exists to bound spend, does not apply to it.
    if settings.ai_default_provider != "ollama" and not budget.explains_findings:
        return f"Deep scans are not included in the {budget.plan} plan."
    return None
