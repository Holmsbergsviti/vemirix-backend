"""
AI triage agent.

The model is replaced by a scripted provider, so these tests pin the parts
that must hold whatever a model says: what it is shown, which decisions are
accepted, what happens to findings, and that spend stops where it should.
"""
from __future__ import annotations

import os
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.ai.agent.candidates import find_candidates
from app.ai.agent.triage import SCANNER_NAME, TriageAgent, TriageBudget
from app.ai.agent.workspace import RepoWorkspace, WorkspaceError
from app.ai.providers.anthropic import AnthropicProvider, _messages_of
from app.ai.providers.base import (
    LLMProvider,
    ToolCall,
    ToolConversation,
    ToolResult,
    ToolTurn,
)
from app.scanners.normalize import CanonicalFinding

SAST_WEB = Path(__file__).resolve().parent.parent / "evals" / "corpus" / "sast_web"


class ScriptedProvider(LLMProvider):
    """Plays back one list of tool calls per turn, and records what it was sent."""

    name = "scripted"

    def __init__(self, turns, fail: bool = False):
        self.turns = list(turns)
        self.fail = fail
        self.briefs: list[str] = []
        self.results: list[list[ToolResult]] = []

    async def chat_with_tools(self, system, conversation, tools, model_profile="balanced", max_tokens=16000):
        if self.fail:
            raise RuntimeError("provider down")
        first = conversation.entries[0]
        if not self.briefs or self.briefs[-1] != first:
            self.briefs.append(first)
        if isinstance(conversation.entries[-1], list):
            self.results.append(conversation.entries[-1])
        calls = self.turns.pop(0) if self.turns else []
        if callable(calls):
            calls = calls(conversation)
        return ToolTurn(
            text="",
            tool_calls=[ToolCall(f"t{i}", name, args) for i, (name, args) in enumerate(calls)],
            stop_reason="tool_use" if calls else "end_turn",
            prompt_tokens=1000,
            completion_tokens=100,
        )

    async def generate_text(self, *a, **k):
        raise RuntimeError("not scripted")

    async def generate_json(self, *a, **k):
        raise RuntimeError("not scripted")

    async def health_check(self):
        return True


def _finding(title, line, severity="medium", category="sast", file="app/views.py") -> CanonicalFinding:
    return CanonicalFinding(
        scanner="sast", category=category, severity=severity, confidence=0.8,
        title=title, description="", fingerprint=f"{title}{line}", file_path=file, line_start=line,
    )


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    dest = tmp_path / "repo"
    shutil.copytree(SAST_WEB, dest)
    (dest / "labels.json").unlink()
    return dest


def _findings():
    return [
        _finding("Use of pickle (B301)", 24),                 # F1 after sorting by file/line
        _finding("Consider possible security implications of pickle (B403)", 4, severity="low"),
        _finding("Hardcoded password (B105)", 13, category="auth"),
    ]


# ── Candidates ─────────────────────────────────────────────────────────────

def test_candidates_are_the_three_bandit_blind_spots(repo):
    found = find_candidates(RepoWorkspace(repo), [])
    assert [(c.kind, c.line) for c in found] == [
        ("ssrf", 39), ("path_traversal", 45), ("jwt_unverified", 50),
    ]


def test_candidate_already_reported_by_a_scanner_is_skipped(repo):
    covered = [_finding("Outbound request to a customer-supplied URL (SSRF)", 39)]
    assert "ssrf" not in [c.kind for c in find_candidates(RepoWorkspace(repo), covered)]


def test_literal_url_and_test_code_are_not_candidates(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "client.py").write_text(
        'import requests\nrequests.get("https://api.example.com/health", timeout=3)\n'
    )
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_views.py").write_text("import jwt\njwt.decode(tok, options={})\n")
    assert find_candidates(RepoWorkspace(tmp_path), []) == []


# ── Workspace rails ────────────────────────────────────────────────────────

def test_workspace_refuses_paths_outside_the_clone(repo, tmp_path):
    ws = RepoWorkspace(repo)
    (tmp_path / "secret.txt").write_text("outside")
    os.symlink(tmp_path / "secret.txt", repo / "link.txt")
    for path in ("../secret.txt", "/etc/passwd", "link.txt", "app/../../secret.txt"):
        with pytest.raises(WorkspaceError):
            ws.excerpt(path, 1, 5)


def test_workspace_masks_credentials_before_the_model_sees_them(repo):
    (repo / "app" / "keys.py").write_text('STRIPE = "sk_live_' + "4eC39HqLyjWDarjtT1zdp7dc" + '"\n')
    ws = RepoWorkspace(repo)
    assert "4eC39HqLyjWDarjtT1zdp7dc" not in ws.excerpt("app/keys.py", 1, 1)
    assert "4eC39HqLyjWDarjtT1zdp7dc" not in ws.search("STRIPE")


def test_workspace_keeps_dot_directories(repo):
    (repo / ".github").mkdir()
    (repo / ".github" / "ci.yml").write_text("on: push\n")
    assert "on: push" in RepoWorkspace(repo).excerpt("./.github/ci.yml", 1, 1)


# ── The loop ───────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_decisions_are_applied_and_grounded_reports_added(repo):
    # Items in file order: F1 import pickle (line 4), F2 pickle.loads (24),
    # C1 ssrf (39), C2 traversal (45), C3 jwt (50).
    provider = ScriptedProvider([
        [
            ("decide_finding", {"finding_id": "F1", "verdict": "not_exploitable",
                                "reason": "Importing pickle does nothing; the loads call on line 24 is the issue."}),
            ("decide_finding", {"finding_id": "F2", "verdict": "exploitable", "severity": "critical",
                                "reason": "pickle.loads on the raw request body is remote code execution."}),
            ("report_issue", {"candidate_id": "C1", "kind": "ssrf", "path": "app/views.py", "line": 39,
                              "evidence": 'resp = requests.get(request.args["url"], timeout=5)',
                              "severity": "high",
                              "reason": "The URL comes straight from the query string and is fetched from inside the VPC."}),
            ("clear_candidate", {"candidate_id": "C2",
                                 "reason": "Pretend for this test that the name is validated elsewhere."}),
            ("report_issue", {"candidate_id": "C3", "kind": "jwt_unverified", "path": "app/views.py", "line": 52,
                              "evidence": 'options={"verify_signature": False},', "severity": "critical",
                              "reason": "Signature verification is off and the claims are trusted for identity."}),
        ],
        [("finish", {"summary": "done"})],
    ])
    findings = _findings()
    result = await TriageAgent(provider).run(repo, findings)

    # The credential finding was never offered.
    assert "Hardcoded password" not in provider.briefs[0]
    assert "F3" not in provider.briefs[0]

    by_title = {f.title: f for f in result.findings}
    imp = by_title["Consider possible security implications of pickle (B403)"]
    assert imp.suppressed and imp.agent_verdict == "not_exploitable"
    assert imp.suppressed_reason.startswith("AI triage: ")

    loads = by_title["Use of pickle (B301)"]
    assert loads.severity == "critical" and loads.agent_verdict == "exploitable"
    assert "medium → critical" in loads.agent_rationale

    ssrf = by_title["Server-side request forgery"]
    assert (ssrf.scanner, ssrf.file_path, ssrf.line_start, ssrf.severity) == (SCANNER_NAME, "app/views.py", 39, "high")
    assert ssrf.agent_verdict == "exploitable" and ssrf.agent_reported and "CWE-918" in ssrf.description and ssrf.remediation

    assert by_title["JWT accepted without verifying its signature"].line_start == 52
    assert result.stats.exploitable == 1 and result.stats.dismissed == 1
    assert result.stats.reported == 2 and result.stats.cleared == 1
    assert result.stats.undecided == 0 and result.stats.stopped == []
    assert by_title["Hardcoded password (B105)"].agent_verdict is None


@pytest.mark.asyncio
async def test_invented_or_duplicate_issues_are_refused(repo):
    provider = ScriptedProvider([
        [
            # Not on that line.
            ("report_issue", {"kind": "ssrf", "path": "app/views.py", "line": 20,
                              "evidence": "requests.get(request.args['url'])", "severity": "high",
                              "reason": "Made-up quote that is not in the file at that place."}),
            # A file the model was never shown.
            ("report_issue", {"kind": "other", "path": "app/safe.py", "line": 13, "title": "Weak random",
                              "evidence": "return random.choice(AVATAR_COLOURS)", "severity": "low",
                              "reason": "Reported without reading the file first, must be refused."}),
            # The scanner already has this one.
            ("report_issue", {"kind": "deserialization", "path": "app/views.py", "line": 24,
                              "evidence": "state = pickle.loads(request.get_data())", "severity": "critical",
                              "reason": "Duplicate of the scanner's pickle finding on the same line."}),
            # Too thin a reason to dismiss on.
            ("decide_finding", {"finding_id": "F2", "verdict": "not_exploitable", "reason": "fine"}),
            ("decide_finding", {"finding_id": "F9", "verdict": "exploitable",
                                "reason": "An id that does not exist in this batch at all."}),
        ],
        [("finish", {"summary": "x"})],
        [("finish", {"summary": "x"})],
    ])
    result = await TriageAgent(provider).run(repo, _findings())

    errors = [r for r in provider.results[0] if r.is_error]
    assert len(errors) == 5
    assert "does not appear" in errors[0].content
    assert "Read app/safe.py" in errors[1].content
    assert "already reported" in errors[2].content
    # First finish is refused while items are undecided, the second accepted.
    assert "Still undecided" in provider.results[1][0].content
    assert not any(f.scanner == SCANNER_NAME for f in result.findings)
    assert not any(f.suppressed for f in result.findings)
    assert result.stats.undecided == 5


@pytest.mark.asyncio
async def test_a_model_that_never_finishes_is_stopped(repo):
    loop = [[("read_file", {"path": "app/views.py", "start_line": 1, "end_line": 10})]] * 100
    budget = TriageBudget(max_steps_per_batch=5)
    result = await TriageAgent(ScriptedProvider(loop), budget=budget).run(repo, _findings())
    assert result.stats.steps == 5 and "step limit" in result.stats.stopped
    assert all(f.agent_verdict is None for f in result.findings)


@pytest.mark.asyncio
async def test_token_budget_stops_the_run(repo):
    loop = [[("search_code", {"pattern": "jwt"})]] * 100
    budget = TriageBudget(max_tokens=3000)
    result = await TriageAgent(ScriptedProvider(loop), budget=budget).run(repo, _findings())
    assert result.stats.steps == 3 and "token budget" in result.stats.stopped


@pytest.mark.asyncio
async def test_provider_failure_leaves_findings_as_scanned(repo):
    findings = _findings()
    result = await TriageAgent(ScriptedProvider([], fail=True)).run(repo, findings)
    assert result.findings == findings
    assert all(f.agent_verdict is None and not f.suppressed for f in findings)
    assert result.stats.stopped == ["provider error"]


@pytest.mark.asyncio
async def test_a_silent_model_is_nudged_once(repo):
    provider = ScriptedProvider([[], []])
    result = await TriageAgent(provider).run(repo, _findings())
    assert result.stats.steps == 2
    assert result.stats.undecided == 5


# ── Engine ─────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_engine_scores_only_findings_triage_kept(repo):
    from app.ai.engine import AIEngine

    provider = ScriptedProvider([
        [("decide_finding", {"finding_id": "F2", "verdict": "not_exploitable",
                             "reason": "Pretend for this test that the body is signed and verified first."}),
         ("finish", {"summary": "x"})],
        [("finish", {"summary": "x"})],
    ])
    engine = AIEngine()
    engine._provider = provider
    result = await engine.run(_findings(), repo_path=repo)

    assert len(result.findings) == 3 and len(result.active_findings) == 2
    assert result.breakdown.medium_count == 1 and result.breakdown.low_count == 1
    assert result.triage is not None and result.triage.dismissed == 1
    assert [u.task_name for u in result.usage] == ["ai_triage"]


# ── Provider plumbing ──────────────────────────────────────────────────────

def test_anthropic_conversation_returns_assistant_content_unchanged():
    raw = [SimpleNamespace(type="thinking", thinking="", signature="sig"),
           SimpleNamespace(type="tool_use", id="tu1", name="finish", input={})]
    conv = ToolConversation()
    conv.user("brief")
    conv.assistant(ToolTurn("", [], "tool_use", 1, 1, raw=raw))
    conv.results([ToolResult("tu1", "Done.")])
    messages = _messages_of(conv)
    assert messages[1] == {"role": "assistant", "content": raw}
    assert messages[2]["content"] == [
        {"type": "tool_result", "tool_use_id": "tu1", "content": "Done.", "is_error": False}
    ]


@pytest.mark.asyncio
async def test_anthropic_tool_call_request_shape():
    resp = SimpleNamespace(
        content=[SimpleNamespace(type="thinking", thinking=""),
                 SimpleNamespace(type="tool_use", id="tu1", name="finish", input={"summary": "ok"})],
        stop_reason="tool_use",
        usage=SimpleNamespace(input_tokens=10, output_tokens=5,
                              cache_read_input_tokens=90, cache_creation_input_tokens=0),
    )
    sent = {}

    async def create(**kwargs):
        sent.update(kwargs)
        return resp

    provider = AnthropicProvider(api_key="test")
    provider._client = SimpleNamespace(beta=SimpleNamespace(messages=SimpleNamespace(create=create)))
    conv = ToolConversation()
    conv.user("brief")
    from app.ai.agent.prompts import TOOLS
    turn = await provider.chat_with_tools("sys", conv, TOOLS)

    assert turn.tool_calls[0].name == "finish" and turn.tool_calls[0].arguments == {"summary": "ok"}
    assert turn.prompt_tokens == 100 and turn.raw is resp.content
    assert sent["tool_choice"] == {"type": "auto"}
    assert sent["cache_control"] == {"type": "ephemeral"}
    assert sent["fallbacks"] == "default"
    assert {t["name"] for t in sent["tools"]} >= {"read_file", "decide_finding", "report_issue", "finish"}


def test_eval_scores_dismissals_as_the_agents_own_record():
    from evals.run_eval import _score

    labels = {
        "expected": [{"id": "pickle", "file": "app/views.py", "line": 24, "note": "real"}],
        "traps": [{"id": "import", "file": "app/views.py", "line": 4, "note": "fine"}],
    }
    real, trap = _finding("Use of pickle (B301)", 24), _finding("import pickle (B403)", 4)
    real.suppressed = trap.suppressed = True
    result = _score("case", labels, [real, trap])
    assert [w["label_id"] for w in result.wrongly_dismissed] == ["pickle"]
    assert result.rightly_dismissed == ["import"]
    # Hiding a real issue is a miss, and hiding a trap is not a false positive.
    assert [fn["id"] for fn in result.false_negatives] == ["pickle"]
    assert result.false_positives == []


@pytest.mark.asyncio
async def test_needs_review_keeps_the_finding_in_the_report(repo):
    provider = ScriptedProvider([
        [("decide_finding", {"finding_id": "F2", "verdict": "needs_review",
                             "reason": "Cannot see from this file whether the body is signed."}),
         ("finish", {"summary": "x"})],
        [("finish", {"summary": "x"})],
    ])
    result = await TriageAgent(provider).run(repo, _findings())
    loads = next(f for f in result.findings if f.title == "Use of pickle (B301)")
    assert loads.agent_verdict == "needs_review" and not loads.suppressed
    assert result.stats.needs_review == 1


# ── Architecture map ───────────────────────────────────────────────────────

_ARCH = {
    "services": [{"id": "web", "root": ""}],
    "nodes": [
        {"id": "web:views", "service": "web", "category": "component", "label": "views",
         "tag": "CONTROLLER", "file": "app/views.py", "line": 1, "endLine": 200},
    ],
    "flows": [
        {"kind": "http", "name": "POST /upload", "http": {"verb": "POST", "path": "/upload"},
         "entry": "web:views", "steps": [{"from": "actor:http", "to": "web:views"}]},
    ],
}


@pytest.mark.asyncio
async def test_the_brief_says_what_reaches_each_finding_and_logic_findings_are_triaged(repo):
    provider = ScriptedProvider([
        [("entry_points", {"path": "app/views.py", "line": 24})],
        [("finish", {"summary": "done"})],
    ])
    findings = [
        _finding("Use of pickle (B301)", 24),
        _finding("Check-then-write race on a balance", 30, category="logic"),
    ]
    await TriageAgent(provider).run(repo, findings, architecture=_ARCH)
    brief = provider.briefs[0]
    assert "Architecture: In views (CONTROLLER). Reached from HTTP routes: POST /upload." in brief
    assert "[logic]" in brief and "Check-then-write race" in brief
    tool_out = provider.results[0][0].content
    assert "POST /upload" in tool_out


@pytest.mark.asyncio
async def test_without_a_map_the_brief_has_no_architecture_line(repo):
    provider = ScriptedProvider([[("entry_points", {"path": "app/views.py"})], [("finish", {})]])
    await TriageAgent(provider).run(repo, [_finding("Use of pickle (B301)", 24)])
    assert "Architecture:" not in provider.briefs[0]
    assert provider.results[0][0].content == "This scan has no architecture map."


def test_prompt_version_names_the_architecture_change():
    from app.ai.agent.prompts import PROMPT_VERSION, TOOLS

    assert PROMPT_VERSION == "triage-v2-2026-12-09"
    assert "entry_points" in {t.name for t in TOOLS}
