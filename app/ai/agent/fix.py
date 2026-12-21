"""
AI fix agent: writes the smallest change that removes one finding.

The model reads the checkout and edits it through tools. It never holds a
GitHub token, runs a command, or decides that its work is good enough:

- Edits only touch existing text files the model has read, by exact unique
  match, inside a size limit. CI definitions, lockfiles, git metadata and the
  scanner's own ignore file are off limits, and so are comments that silence a
  scanner: a "fix" must not work by hiding the code.
- Credentials are masked in everything the model reads, so a line holding one
  cannot be matched and is left alone.
- Submitting runs a check the caller supplies (the scanners, on the edited
  checkout). A failed check goes back to the model, a few times at most.

The caller opens the pull request, and a person merges it. Nothing from the
repository is executed: only its tests, run by its own CI, can show that the
change keeps the code working, and the pull request says so.
"""
from __future__ import annotations

import ast
import difflib
import json
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path

from app.ai.agent.fix_prompts import FIX_PROMPT_VERSION, FIX_SYSTEM, FIX_TOOLS
from app.ai.agent.triage import _clean_args
from app.ai.agent.workspace import MAX_FILE_BYTES, RepoWorkspace, WorkspaceError
from app.ai.providers.base import LLMProvider, ToolCall, ToolConversation, ToolResult
from app.core.logging import get_logger
from app.scanners.base import IGNORE_FILENAME, IgnoreRules
from app.scanners.normalize import CanonicalFinding, mask_source

logger = get_logger(__name__)

_CONTEXT_LINES = 25

# Changing these can run code in CI, change what is installed, or change what
# the scanners look at. None is where a code finding gets fixed.
_BLOCKED_DIRS = (".git/", ".github/", ".gitlab/", ".circleci/", ".husky/")
_BLOCKED_NAMES = frozenset({
    IGNORE_FILENAME, ".gitattributes", ".gitmodules", ".gitlab-ci.yml", "Jenkinsfile",
    "azure-pipelines.yml", "bitbucket-pipelines.yml", ".travis.yml", ".bandit", "CODEOWNERS",
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock", "Pipfile.lock",
    "Cargo.lock", "go.sum", "Gemfile.lock", "composer.lock",
})
_SILENCER = re.compile(
    r"\bnosec\b|\bnosemgrep\b|\bnoqa\b|eslint-disable|@SuppressWarnings|#nosec|"
    r"\bNOSONAR\b|rubocop:disable|pragma warning disable",
    re.IGNORECASE,
)
# Characters that make code read differently from how it runs, or not at all.
_HIDDEN = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\x00]")
_MASK = "****REDACTED****"

# Given the changed paths, returns None when the edited checkout passes, else
# what is wrong with it. Raises (not ValueError) when it could not check.
Check = Callable[[set[str]], Awaitable[str | None]]


@dataclass
class FixBudget:
    max_steps: int = 40
    max_tokens: int = 200_000   # prompt + completion
    max_checks: int = 3
    max_files: int = 5
    max_changed_lines: int = 200


@dataclass
class FixResult:
    ok: bool
    # The model's words: what it changed, or why it gave up.
    summary: str = ""
    # Why there is no fix, when ok is False. Written here, not by the model.
    error: str | None = None
    # Repo-relative path -> new content.
    files: dict[str, str] = field(default_factory=dict)
    diff: str = ""
    steps: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0


class FixAgent:
    def __init__(
        self, provider: LLMProvider, model_profile: str = "balanced", budget: FixBudget | None = None,
    ) -> None:
        self.provider = provider
        self.model_profile = model_profile
        self.budget = budget or FixBudget()
        # Kept here too, so spend can be metered when the run raises.
        self.result = FixResult(ok=False)

    async def run(
        self, repo_path: Path, finding: CanonicalFinding, check: Check,
        ignore: IgnoreRules | None = None,
    ) -> FixResult:
        self.ws = RepoWorkspace(repo_path, ignore)
        self._original: dict[str, str] = {}
        self._current: dict[str, str] = {}
        self._check = check
        self._checks = 0
        self._end: FixResult | None = None
        result = self.result = FixResult(ok=False)

        conversation = ToolConversation()
        conversation.user(self._brief(finding))
        nudged = False
        for _ in range(self.budget.max_steps):
            if result.prompt_tokens + result.completion_tokens >= self.budget.max_tokens:
                result.error = "The AI ran out of its token budget before it had a fix that passes."
                break
            try:
                turn = await self.provider.chat_with_tools(
                    FIX_SYSTEM, conversation, FIX_TOOLS, model_profile=self.model_profile,
                )
            except Exception as e:
                logger.warning("Fix agent turn failed", error=str(e))
                result.error = "The AI provider failed. Try again in a few minutes."
                break
            result.steps += 1
            result.prompt_tokens += turn.prompt_tokens
            result.completion_tokens += turn.completion_tokens
            conversation.assistant(turn)

            if turn.stop_reason == "refusal":
                result.error = "The AI declined to work on this finding."
                break
            if not turn.tool_calls:
                if nudged:
                    result.error = "The AI stopped without submitting a fix."
                    break
                nudged = True
                conversation.user("Call submit_fix when the change is complete, or give_up with the reason.")
                continue

            # One at a time and in order: a submit must see the edits before it.
            outcomes = []
            for call in turn.tool_calls:
                if self._end is not None:
                    outcomes.append(ToolResult(call.id, "The task has ended.", is_error=True))
                else:
                    outcomes.append(await self._execute(call))
            conversation.results(outcomes)
            if self._end is not None:
                result.ok, result.summary, result.error = self._end.ok, self._end.summary, self._end.error
                break
        else:
            result.error = "The AI ran out of steps before it had a fix that passes."

        if result.ok:
            result.files = self._changed()
            result.diff = self._diff()
        logger.info(
            "Fix agent finished", ok=result.ok, error=result.error, steps=result.steps,
            checks=self._checks, prompt_version=FIX_PROMPT_VERSION,
            prompt_tokens=result.prompt_tokens, completion_tokens=result.completion_tokens,
        )
        return result

    def _brief(self, f: CanonicalFinding) -> str:
        line = f.line_start or 1
        parts = [
            "Fix this finding.\n",
            f"[{f.severity}] {f.title}\n{f.file_path}:{line}\n",
            (f.description or "").strip()[:2000],
        ]
        if f.agent_rationale:
            parts.append(f"\nTriage note: {f.agent_rationale.strip()[:1000]}")
        if f.remediation:
            parts.append(f"\nSuggested remediation: {f.remediation.strip()[:1000]}")
        code = self.ws.excerpt(f.file_path, line - _CONTEXT_LINES, (f.line_end or line) + _CONTEXT_LINES)
        parts.append(f"\n```\n{code}\n```")
        # Titles and descriptions can quote the repository.
        return mask_source("\n".join(parts))

    # ── Tools ──────────────────────────────────────────────────────────────

    async def _execute(self, call: ToolCall) -> ToolResult:
        try:
            # Empty new_text is a deletion, which _clean_args would drop.
            args = dict(call.arguments) if call.name == "edit_file" else _clean_args(call.arguments)
            if call.name == "read_file":
                text = self.ws.excerpt(args["path"], int(args["start_line"]), int(args["end_line"]))
            elif call.name == "search_code":
                text = self.ws.search(args["pattern"], args.get("path_glob"))
            elif call.name == "edit_file":
                text = self._edit(args["path"], args["old_text"], args["new_text"])
            elif call.name == "submit_fix":
                text = await self._submit(args["summary"])
            elif call.name == "give_up":
                reason = str(args["reason"]).strip()
                self._end = FixResult(ok=False, error=f"No safe automatic fix: {mask_source(reason)[:1000]}")
                text = "Done."
            else:
                raise ValueError(f"Unknown tool {call.name!r}.")
            return ToolResult(call.id, text)
        except (WorkspaceError, ValueError) as e:
            return ToolResult(call.id, str(e), is_error=True)
        except (KeyError, TypeError) as e:
            return ToolResult(call.id, f"Bad arguments for {call.name}: {e}", is_error=True)

    def _edit(self, path: str, old: str, new: str) -> str:
        if not isinstance(old, str) or not isinstance(new, str) or not old.strip():
            raise ValueError("old_text must be the exact code to replace.")
        rel, target = self.ws.resolve(path)
        # The path as written must be the file itself: an edit through a
        # symlink would land somewhere the reviewer is not told about.
        probe = self.ws.root
        for part in path.strip().replace("\\", "/").split("/"):
            probe = probe / part
            if probe.is_symlink():
                raise ValueError(f"{path} goes through a symbolic link; edit the real file.")
        if _blocked(rel):
            raise ValueError(f"{rel} must not be changed by an automatic fix.")
        if rel not in self.ws.seen:
            raise ValueError(f"Read {rel} before editing it.")
        if _MASK in old or _MASK in new:
            raise ValueError("That includes a masked credential. Leave that line alone and edit around it.")
        if _HIDDEN.search(new):
            raise ValueError("new_text contains invisible characters.")
        if len(_SILENCER.findall(new)) > len(_SILENCER.findall(old)):
            raise ValueError("Do not silence the scanner; change the code so the finding no longer applies.")
        if rel not in self._current and len(self._current) >= self.budget.max_files:
            raise ValueError(f"A fix may change at most {self.budget.max_files} files.")

        before = self._current.get(rel)
        if before is None:
            before = _read(target, rel)
        if "\r\n" in before:
            old, new = _crlf(old), _crlf(new)
        count = before.count(old)
        if count != 1:
            raise ValueError(
                f"old_text appears {count} times in {rel}; it must appear exactly once. "
                + ("Copy it exactly as in the file, without line numbers." if count == 0
                   else "Include more of the surrounding lines.")
            )
        after = before.replace(old, new, 1)
        original = self._original.get(rel, before)
        _check_syntax(rel, original, after)
        changed = sum(
            _changed_lines(self._original[r], text) for r, text in self._current.items() if r != rel
        ) + _changed_lines(original, after)
        if changed > self.budget.max_changed_lines:
            raise ValueError(
                f"That makes {changed} changed lines; the limit is {self.budget.max_changed_lines}. "
                "Make a smaller change, or give_up."
            )

        target.write_bytes(after.encode("utf-8"))
        self._original[rel] = original
        self._current[rel] = after
        self.ws.forget(rel)
        line = before[: before.index(old)].count("\n") + 1
        return f"Edited {rel}. It now reads:\n" + self.ws.excerpt(rel, line - 3, line + new.count("\n") + 3)

    async def _submit(self, summary: str) -> str:
        if not self._changed():
            raise ValueError("Nothing has changed yet. Edit the code first, or give_up.")
        if self._checks >= self.budget.max_checks:
            self._end = FixResult(ok=False, error="The AI could not write a change that passes the scanners.")
            return "Out of attempts."
        self._checks += 1
        problem = await self._check(set(self._changed()))
        if problem:
            if self._checks >= self.budget.max_checks:
                self._end = FixResult(
                    ok=False, error="The AI could not write a change that passes the scanners.",
                )
            raise ValueError(mask_source(problem))
        self._end = FixResult(ok=True, summary=str(summary).strip())
        return "Passed."

    # ── The change ─────────────────────────────────────────────────────────

    def _changed(self) -> dict[str, str]:
        return {r: text for r, text in self._current.items() if text != self._original[r]}

    def _diff(self) -> str:
        """Unified diff with credentials masked, for showing. Never applied."""
        out: list[str] = []
        for rel, text in sorted(self._changed().items()):
            out.extend(difflib.unified_diff(
                self._original[rel].splitlines(), text.splitlines(),
                f"a/{rel}", f"b/{rel}", lineterm="",
            ))
        return mask_source("\n".join(out))


def _blocked(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1]
    return name in _BLOCKED_NAMES or any(f"/{rel}".find(f"/{d}") >= 0 for d in _BLOCKED_DIRS)


def _read(target: Path, rel: str) -> str:
    if target.stat().st_size > MAX_FILE_BYTES:
        raise ValueError(f"{rel} is too large to edit.")
    try:
        # Bytes, not read_text: line endings must survive untouched.
        return target.read_bytes().decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError(f"{rel} is not UTF-8 text.") from None


def _crlf(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\n", "\r\n")


def _changed_lines(before: str, after: str) -> int:
    diff = difflib.unified_diff(before.splitlines(), after.splitlines(), n=0, lineterm="")
    return sum(1 for d in diff if d[:1] in "+-" and d[:3] not in ("+++", "---"))


def _check_syntax(rel: str, before: str, after: str) -> None:
    """
    Refuse an edit that breaks a file that parsed before.

    It also keeps the scanner check honest: Bandit skips a file it cannot
    parse, so broken code would look like fixed code.
    """
    parse = {".py": ast.parse, ".json": json.loads}.get(Path(rel).suffix)
    if parse is None:
        return
    try:
        parse(before)
    except (SyntaxError, ValueError):
        return
    try:
        parse(after)
    except (SyntaxError, ValueError) as e:
        raise ValueError(f"That edit leaves {rel} with a syntax error ({e}). It was not applied.") from None
