"""
AI triage agent: a second opinion on every static-analysis finding, and a look
at the places rules cannot judge.

The model is given findings and candidate sites with the code around them, and
a few tools to read further (see prompts.py). It answers by calling decision
tools. Each decision is checked here before it counts:

- A finding can only be ruled not exploitable with a reason, after its code
  was shown. Undecided is the safe side: "needs_review" keeps it.
  Credential findings are never offered: their values are masked, so the model
  could not judge them, and the secrets scanner has its own policy.
- A reported issue must name a real file and line in the checkout, and quote
  the code on that line. A quote that is not there is refused, so an issue the
  model imagined cannot reach the report.
- An issue already reported, by a scanner or earlier in the run, is refused.

Dismissed findings are not deleted. They are suppressed with the agent's
reason: out of the risk score and the PDF, still in the database and visible
in the UI, so a wrong dismissal can be seen and argued with.

Spend is bounded by a step limit per batch and a token budget per scan. When
either runs out, or the provider fails or declines, what was decided so far is
kept and everything else is left exactly as the scanners reported it.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.ai.agent.candidates import Candidate, find_candidates
from app.ai.agent.prompts import KINDS, PROMPT_VERSION, SEVERITIES, SYSTEM, TOOLS
from app.ai.agent.workspace import RepoWorkspace, WorkspaceError
from app.ai.providers.base import LLMProvider, ToolCall, ToolConversation, ToolResult
from app.core.logging import get_logger
from app.scanners.architecture import describe_reach
from app.scanners.base import IgnoreRules
from app.scanners.normalize import CanonicalFinding, mask_source

logger = get_logger(__name__)

SCANNER_NAME = "ai_triage"

# Findings the agent is asked about. Dependencies are judged by advisory data,
# credentials by the secrets scanner; neither is a question about this code.
ELIGIBLE_CATEGORIES = frozenset({"sast", "configuration", "logic"})

_SEVERITY_ORDER = {s: i for i, s in enumerate(SEVERITIES)}
_VERDICTS = ("exploitable", "needs_review", "not_exploitable")
_MIN_REASON = 20
_CONTEXT_LINES = 4

_KIND_TITLES = {
    "ssrf": "Server-side request forgery",
    "path_traversal": "Path traversal",
    "jwt_unverified": "JWT accepted without verifying its signature",
    "injection": "Injection",
    "deserialization": "Unsafe deserialization",
}
_KIND_CWE = {
    "ssrf": "CWE-918",
    "path_traversal": "CWE-22",
    "jwt_unverified": "CWE-347",
    "injection": "CWE-74",
    "deserialization": "CWE-502",
}
_KIND_DESCRIPTIONS = {
    "ssrf": (
        "The service makes a request to a URL an attacker controls. From inside the network that "
        "reaches internal services and cloud metadata endpoints the attacker cannot reach directly."
    ),
    "path_traversal": (
        "A file path is built from attacker input, so '../' or an absolute path reads or writes "
        "files outside the intended directory."
    ),
    "jwt_unverified": (
        "A JWT is decoded without checking its signature and its claims are then trusted, so "
        "anyone can mint a token that says they are any user."
    ),
}
_KIND_FIX = {
    "ssrf": (
        "Do not fetch a URL the customer chose. Map their choice to an allowlisted host, or resolve "
        "the hostname, reject private, loopback and link-local addresses, and pin the request to the "
        "address you checked."
    ),
    "path_traversal": (
        "Resolve the joined path and check it is still inside the intended directory (or use "
        "werkzeug.utils.safe_join / send_from_directory), and reject absolute paths and '..'."
    ),
    "jwt_unverified": (
        "Verify the signature: pass the signing key and an explicit `algorithms=[...]` list to "
        "jwt.decode, and never disable verify_signature for a token you then trust."
    ),
}
# Title words that mean an existing finding already covers a kind.
_KIND_WORDS = {
    "ssrf": ("ssrf", "request forgery", "outbound request"),
    "path_traversal": ("traversal",),
    "jwt_unverified": ("jwt",),
    "injection": ("injection", "sql", "b608", "b602", "b605"),
    "deserialization": ("deserializ", "pickle", "yaml", "marshal", "b301", "b506"),
}


@dataclass
class TriageBudget:
    max_items: int = 60             # findings + candidates per scan
    batch_size: int = 20
    max_steps_per_batch: int = 24   # model turns per batch
    max_tokens: int = 400_000       # prompt + completion, whole scan
    max_reports: int = 20


@dataclass
class TriageStats:
    prompt_version: str = PROMPT_VERSION
    batches: int = 0
    steps: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    exploitable: int = 0
    needs_review: int = 0
    dismissed: int = 0      # not_exploitable: suppressed
    reported: int = 0
    cleared: int = 0
    undecided: int = 0
    stopped: list[str] = field(default_factory=list)


@dataclass
class TriageResult:
    findings: list[CanonicalFinding]
    stats: TriageStats


@dataclass
class _Decision:
    verdict: str            # exploitable | needs_review | not_exploitable | report | clear
    reason: str
    severity: str | None = None


class _Batch:
    """One conversation's items and the decisions made on them."""

    def __init__(
        self,
        agent: TriageAgent,
        findings: dict[str, CanonicalFinding],
        candidates: dict[str, Candidate],
    ) -> None:
        self.agent = agent
        self.findings = findings
        self.candidates = candidates
        self.decisions: dict[str, _Decision] = {}
        self.finished = False
        self._finish_warned = False

    @property
    def undecided(self) -> list[str]:
        return [i for i in (*self.findings, *self.candidates) if i not in self.decisions]

    def brief(self) -> str:
        ws = self.agent.ws
        parts = ["Triage these items. Code is shown with line numbers; masked values are credentials.\n"]
        for fid, f in self.findings.items():
            reach = describe_reach(self.agent.architecture, f.file_path, f.line_start)
            parts.append(
                f"## {fid}  [{f.severity}] [{f.category}] {f.file_path}:{f.line_start}  {f.title}\n"
                + (f"Architecture: {reach}\n" if reach else "")
                + f"{(f.description or '').strip()[:400]}\n"
                f"```\n{ws.excerpt(f.file_path, f.line_start - _CONTEXT_LINES, (f.line_end or f.line_start) + _CONTEXT_LINES)}\n```\n"
            )
        for cid, c in self.candidates.items():
            parts.append(
                f"## {cid}  possible {c.kind.replace('_', ' ')}  {c.file_path}:{c.line}\n"
                f"```\n{ws.excerpt(c.file_path, c.line - _CONTEXT_LINES, c.line + _CONTEXT_LINES)}\n```\n"
            )
        return "\n".join(parts)

    # ── Tool dispatch ──────────────────────────────────────────────────────

    def execute(self, call: ToolCall) -> ToolResult:
        handler = getattr(self, f"_tool_{call.name}", None)
        if handler is None:
            return ToolResult(call.id, f"Unknown tool {call.name!r}.", is_error=True)
        try:
            return ToolResult(call.id, handler(**_clean_args(call.arguments)))
        except (WorkspaceError, ValueError) as e:
            return ToolResult(call.id, str(e), is_error=True)
        except TypeError as e:
            return ToolResult(call.id, f"Bad arguments for {call.name}: {e}", is_error=True)

    def _tool_read_file(self, path: str, start_line: int, end_line: int) -> str:
        return self.agent.ws.excerpt(path, int(start_line), int(end_line))

    def _tool_search_code(self, pattern: str, path_glob: str | None = None) -> str:
        return self.agent.ws.search(pattern, path_glob or None)

    def _tool_entry_points(self, path: str, line: int | None = None) -> str:
        if not self.agent.architecture:
            return "This scan has no architecture map."
        self.agent.ws.resolve(path)  # same path rules as read_file
        return describe_reach(self.agent.architecture, path, int(line) if line else None) or ""

    def _tool_decide_finding(
        self, finding_id: str, verdict: str, reason: str, severity: str | None = None,
    ) -> str:
        f = self.findings.get(finding_id)
        if f is None:
            raise ValueError(f"{finding_id!r} is not a finding in this batch: {', '.join(self.findings) or 'none'}.")
        if verdict not in _VERDICTS:
            raise ValueError(f"verdict must be one of {', '.join(_VERDICTS)}.")
        if severity is not None and severity not in _SEVERITY_ORDER:
            raise ValueError(f"severity must be one of {', '.join(SEVERITIES)}.")
        _require_reason(reason)
        self.decisions[finding_id] = _Decision(verdict, reason.strip(), severity)
        return f"Recorded: {finding_id} {verdict.replace('_', ' ')}."

    def _tool_clear_candidate(self, candidate_id: str, reason: str) -> str:
        if candidate_id not in self.candidates:
            raise ValueError(f"{candidate_id!r} is not a candidate in this batch: {', '.join(self.candidates) or 'none'}.")
        _require_reason(reason)
        self.decisions[candidate_id] = _Decision("clear", reason.strip())
        return f"Recorded: {candidate_id} cleared."

    def _tool_report_issue(
        self, kind: str, path: str, line: int, evidence: str, severity: str, reason: str,
        candidate_id: str | None = None, title: str | None = None,
    ) -> str:
        if candidate_id and candidate_id not in self.candidates:
            raise ValueError(f"{candidate_id!r} is not a candidate in this batch.")
        if kind not in KINDS:
            raise ValueError(f"kind must be one of {', '.join(KINDS)}.")
        if severity not in _SEVERITY_ORDER:
            raise ValueError(f"severity must be one of {', '.join(SEVERITIES)}.")
        _require_reason(reason)
        finding = self.agent.ground_report(kind, path, int(line), evidence, severity, reason, title)
        if candidate_id:
            self.decisions[candidate_id] = _Decision("report", reason.strip(), severity)
        return f"Reported {finding.title} at {finding.file_path}:{finding.line_start}."

    def _tool_finish(self, summary: str = "") -> str:
        left = self.undecided
        if left and not self._finish_warned:
            self._finish_warned = True
            raise ValueError(
                f"Still undecided: {', '.join(left)}. Decide them, or call finish again to leave "
                "them as the scanners reported them."
            )
        self.finished = True
        return "Done."


class TriageAgent:
    def __init__(
        self,
        provider: LLMProvider,
        model_profile: str = "balanced",
        budget: TriageBudget | None = None,
    ) -> None:
        self.provider = provider
        self.model_profile = model_profile
        self.budget = budget or TriageBudget()
        self.ws: RepoWorkspace
        self.stats = TriageStats()
        self._all: list[CanonicalFinding] = []
        self._reports: list[CanonicalFinding] = []
        self.architecture: dict | None = None

    async def run(
        self,
        repo_path: Path,
        findings: list[CanonicalFinding],
        ignore: IgnoreRules | None = None,
        architecture: dict | None = None,
    ) -> TriageResult:
        self.ws = RepoWorkspace(repo_path, ignore)
        self.architecture = architecture
        self.stats = TriageStats()
        self._all = list(findings)
        self._reports = []

        eligible = sorted(
            (f for f in findings if self._eligible(f)),
            key=lambda f: (_SEVERITY_ORDER.get(f.severity, 9), -f.confidence),
        )[: self.budget.max_items]
        candidates = find_candidates(self.ws, findings)[: max(0, self.budget.max_items - len(eligible))]

        # Items in one file share a batch where possible, so the model reads
        # each file's context once.
        items: list[tuple[str, Any]] = sorted(
            [("F", f) for f in eligible] + [("C", c) for c in candidates],
            key=lambda it: (it[1].file_path, it[1].line_start if it[0] == "F" else it[1].line),
        )
        decisions: list[tuple[_Batch, str, _Decision]] = []
        fcount = ccount = 0
        for start in range(0, len(items), self.budget.batch_size):
            batch_f: dict[str, CanonicalFinding] = {}
            batch_c: dict[str, Candidate] = {}
            for tag, item in items[start:start + self.budget.batch_size]:
                if tag == "F":
                    fcount += 1
                    batch_f[f"F{fcount}"] = item
                else:
                    ccount += 1
                    item.id = f"C{ccount}"
                    batch_c[item.id] = item
            batch = _Batch(self, batch_f, batch_c)
            await self._run_batch(batch)
            decisions.extend((batch, i, d) for i, d in batch.decisions.items())
            self.stats.undecided += len(batch.undecided)
            if self._spent() >= self.budget.max_tokens:
                remaining = len(items) - (start + self.budget.batch_size)
                if remaining > 0:
                    self.stats.undecided += remaining
                    self.stats.stopped.append("token budget")
                break

        for batch, item_id, d in decisions:
            if item_id in batch.findings:
                _apply(batch.findings[item_id], d, self.stats)
            elif d.verdict == "clear":
                self.stats.cleared += 1
        self.stats.reported = len(self._reports)

        logger.info("AI triage complete", **{k: v for k, v in self.stats.__dict__.items()})
        return TriageResult(findings=[*findings, *self._reports], stats=self.stats)

    # ── Internals ──────────────────────────────────────────────────────────

    def _eligible(self, f: CanonicalFinding) -> bool:
        if f.category not in ELIGIBLE_CATEGORIES or f.suppressed or f.commit_sha:
            return False
        if not f.file_path or not f.line_start:
            return False
        try:
            self.ws.lines(f.file_path)
        except WorkspaceError:
            return False
        return True

    def _spent(self) -> int:
        return self.stats.prompt_tokens + self.stats.completion_tokens

    async def _run_batch(self, batch: _Batch) -> None:
        self.stats.batches += 1
        conversation = ToolConversation()
        conversation.user(batch.brief())
        nudged = False
        for _ in range(self.budget.max_steps_per_batch):
            if self._spent() >= self.budget.max_tokens:
                self.stats.stopped.append("token budget")
                return
            try:
                turn = await self.provider.chat_with_tools(
                    SYSTEM, conversation, TOOLS, model_profile=self.model_profile,
                )
            except Exception as e:
                logger.warning("AI triage turn failed", error=str(e))
                self.stats.stopped.append("provider error")
                return
            self.stats.steps += 1
            self.stats.prompt_tokens += turn.prompt_tokens
            self.stats.completion_tokens += turn.completion_tokens
            conversation.assistant(turn)

            if turn.stop_reason == "refusal":
                self.stats.stopped.append("refusal")
                return
            if not turn.tool_calls:
                if not batch.undecided or nudged:
                    return
                nudged = True
                conversation.user(
                    f"Still undecided: {', '.join(batch.undecided)}. Use decide_finding, "
                    "report_issue or clear_candidate for each, then call finish."
                )
                continue

            conversation.results([batch.execute(call) for call in turn.tool_calls])
            if batch.finished:
                return
        self.stats.stopped.append("step limit")

    def ground_report(
        self, kind: str, path: str, line: int, evidence: str, severity: str, reason: str,
        title: str | None,
    ) -> CanonicalFinding:
        """Check a reported issue against the checkout, and turn it into a finding."""
        if len(self._reports) >= self.budget.max_reports:
            raise ValueError("Report limit reached for this scan; report only the most serious issues.")
        rel, _ = self.ws.resolve(path)
        if rel not in self.ws.seen:
            raise ValueError(f"Read {rel} before reporting an issue in it.")
        lines = self.ws.lines(rel)
        if not 1 <= line <= len(lines):
            raise ValueError(f"{rel} has {len(lines)} lines; line {line} does not exist.")

        # The quote must be on the stated line, give or take a multi-line
        # statement. Snapping to where it actually is keeps the location exact.
        want = _squash(evidence)
        if len(want) < 6:
            raise ValueError("Quote the code on that line as evidence.")
        nearby = range(max(1, line - 3), min(len(lines), line + 3) + 1)
        hits = [n for n in nearby if want in _squash(lines[n - 1])]
        if not hits:
            raise ValueError(
                f"The evidence does not appear at or near line {line} of {rel}. "
                "Quote one line of code exactly as it appears in the file."
            )
        line = min(hits, key=lambda n: abs(n - line))

        words = _KIND_WORDS.get(kind, ())
        for other in (*self._all, *self._reports):
            if other.file_path != rel or other.line_start is None or abs(other.line_start - line) > 2:
                continue
            if other.scanner == SCANNER_NAME and other.title.lower().startswith(_title(kind, title).lower()):
                raise ValueError(f"Already reported at {rel}:{other.line_start}.")
            if other.scanner != SCANNER_NAME and any(w in other.title.lower() for w in words):
                raise ValueError(
                    f"A scanner already reported this ({other.title}). Use decide_finding on it instead."
                )

        cwe = _KIND_CWE.get(kind)
        finding = CanonicalFinding(
            scanner=SCANNER_NAME,
            category="sast",
            severity=severity,
            confidence=0.75,
            title=_title(kind, title),
            description=" ".join(
                p for p in (_KIND_DESCRIPTIONS.get(kind, reason.strip()), f"{cwe}." if cwe else "") if p
            ),
            fingerprint=hashlib.sha256(f"{SCANNER_NAME}|{kind}|{rel}|{line}".encode()).hexdigest(),
            file_path=rel,
            line_start=line,
            line_end=line,
            evidence=mask_source(lines[line - 1].strip()),
            remediation=_KIND_FIX.get(kind),
            agent_verdict="exploitable",
            agent_reported=True,
            agent_rationale=reason.strip(),
        )
        self._reports.append(finding)
        return finding


def _apply(f: CanonicalFinding, d: _Decision, stats: TriageStats) -> None:
    f.agent_verdict = d.verdict
    f.agent_rationale = d.reason
    if d.verdict == "not_exploitable":
        f.suppressed = True
        f.suppressed_reason = f"AI triage: {d.reason}"
        stats.dismissed += 1
        return
    if d.severity and d.severity != f.severity:
        f.agent_rationale = f"Severity {f.severity} → {d.severity}. {d.reason}"
        f.severity = d.severity
    if d.verdict == "exploitable":
        stats.exploitable += 1
    else:
        stats.needs_review += 1


def _title(kind: str, title: str | None) -> str:
    if kind in _KIND_TITLES:
        return _KIND_TITLES[kind]
    return (title or "Issue found by AI triage").strip()[:120]


def _squash(text: str) -> str:
    return re.sub(r"\s+", "", text or "")


def _require_reason(reason: str) -> None:
    if len((reason or "").strip()) < _MIN_REASON:
        raise ValueError("Give a reason a developer can check against the code, in a sentence or two.")


def _clean_args(args: dict[str, Any]) -> dict[str, Any]:
    if "_unparseable" in args:
        raise ValueError(f"Tool arguments were not valid JSON: {json.dumps(args['_unparseable'])[:200]}")
    # Empty strings for optional fields mean "not given".
    return {k: v for k, v in args.items() if v not in ("", None)}
