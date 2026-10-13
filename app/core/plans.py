"""
Plan limits and per-scan budgets.

Purpose:
- Define what a single scan is allowed to consume, per plan.
- Give every stage — admission control, the scanners, the AI layer, and later
  the Phase v3 agent — one object to decrement, rather than each inventing its
  own limit.

Two principles behind the numbers:

1. **Refuse early.** Work refused costs nothing; work started costs a clone,
   disk and scanner CPU even if it is abandoned halfway. The repository-size
   check is the highest-leverage limit here because it runs before anything
   is fetched.

2. **Capping AI explanations is the product, not a compromise.** Explaining
   four hundred findings contradicts Vemirix's first principle — nobody reads
   them, and each one costs money. Ranking and explaining the top handful is
   both the cheaper design and the better one.

The numbers are deliberate placeholders. `AIUsageRecord` already records
prompt and completion tokens per task per scan, so replace these with measured
p95 values before any of it is published as a price. See the
TIERING_AND_BUDGETS design note.
"""
from __future__ import annotations

from dataclasses import dataclass


class Plan:
    FREE = "free"
    TEAM = "team"
    ENTERPRISE = "enterprise"


@dataclass(frozen=True)
class ScanBudget:
    """The allowance for one scan."""

    plan: str

    # Admission control — checked before the repository is cloned.
    max_repo_kb: int

    # Scan stage.
    max_files: int
    max_scanner_seconds: int
    max_findings_persisted: int

    # How many commits back the git-history secrets scan reads. Also the clone
    # depth, so it bounds bandwidth and disk as well as scanner time. 0 turns
    # history scanning off.
    max_history_commits: int

    # AI stage. max_ai_findings = 0 means the reasoning layer never runs, so a
    # free scan costs no tokens at all — the deterministic risk score does not
    # call a model.
    max_ai_findings: int
    max_ai_tokens: int
    ai_model_profile: str

    @property
    def explains_findings(self) -> bool:
        return self.max_ai_findings > 0

    @property
    def repo_limit_human(self) -> str:
        return f"{self.max_repo_kb / 1024:.0f} MB"


BUDGETS: dict[str, ScanBudget] = {
    Plan.FREE: ScanBudget(
        plan=Plan.FREE,
        max_repo_kb=50 * 1024,
        max_files=5_000,
        max_scanner_seconds=120,
        max_findings_persisted=200,
        max_history_commits=200,
        max_ai_findings=0,
        max_ai_tokens=0,
        ai_model_profile="fast",
    ),
    Plan.TEAM: ScanBudget(
        plan=Plan.TEAM,
        max_repo_kb=500 * 1024,
        max_files=50_000,
        max_scanner_seconds=600,
        max_findings_persisted=500,
        max_history_commits=2_000,
        max_ai_findings=25,
        max_ai_tokens=200_000,
        ai_model_profile="balanced",
    ),
    Plan.ENTERPRISE: ScanBudget(
        plan=Plan.ENTERPRISE,
        max_repo_kb=5 * 1024 * 1024,
        max_files=500_000,
        max_scanner_seconds=1_800,
        max_findings_persisted=5_000,
        max_history_commits=20_000,
        max_ai_findings=200,
        max_ai_tokens=2_000_000,
        ai_model_profile="best",
    ),
}


def get_budget(plan: str | None) -> ScanBudget:
    """
    Resolve a plan name to its budget, defaulting to free.

    Unknown plan names fall back to the *most* restrictive budget on purpose: a
    typo in a workspace's plan column should cost a user some capability, never
    cost the operator an unbounded bill.
    """
    return BUDGETS.get(plan or Plan.FREE, BUDGETS[Plan.FREE])
