"""
Run the polyglot rules over a repository.

Same exclusion policy as the Bandit scanner: the repository's ignore rules,
plus test code and migrations, because a finding in a test's own code is about
code that never ships. Language-specific test conventions are honoured too
(`*_test.go`, `*.spec.ts`, `UserTest.java`, `spec/`), or a Go repository's
tests would dominate its report.
"""
from __future__ import annotations

import re
from pathlib import Path

from app.scanners.base import RawFinding, ScannerBase
from app.scanners.polyglot.context import FileContext, is_comment
from app.scanners.polyglot.rules import RULES, Rule
from app.scanners.python.secrets import _TEST_FILENAME

_EXTENSIONS: dict[str, str] = {
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "javascript", ".tsx": "javascript", ".mts": "javascript", ".cts": "javascript",
    ".go": "go",
    ".java": "java",
    ".rb": "ruby", ".rake": "ruby", ".erb": "ruby",
    ".php": "php",
    ".cs": "csharp", ".cshtml": "csharp", ".razor": "csharp",
}

# Human names, in the order they are listed to users.
SUPPORTED_LANGUAGES: dict[str, str] = {
    "javascript": "JavaScript / TypeScript",
    "go": "Go",
    "java": "Java",
    "ruby": "Ruby",
    "php": "PHP",
    "csharp": "C#",
}

_EXCLUDED_SEGMENTS = {
    "test", "tests", "__tests__", "spec", "specs", "testdata", "__mocks__",
    "e2e", "cypress", "migrations", "migrate", "post_migrate",
}

# Bundles and declaration files are not code anyone edits by hand.
_GENERATED_NAME = re.compile(r"\.min\.[cm]?js$|\.bundle\.js$|\.d\.[cm]?ts$|-lock\.|\.map$")

_MAX_FILE_BYTES = 1_000_000
_MAX_LINE_CHARS = 2_000   # longer than this is minified or data, not code
_EVIDENCE_CHARS = 300
_SAME_ISSUE_SPAN = 3      # lines within which one taint rule's hits are one issue

_RULES_BY_LANGUAGE: dict[str, tuple[Rule, ...]] = {
    lang: tuple(r for r in RULES if lang in r.languages) for lang in SUPPORTED_LANGUAGES
}

def language_of(path: Path) -> str | None:
    return _EXTENSIONS.get(path.suffix.lower())


class PolyglotSASTScanner(ScannerBase):
    """Static analysis for the languages Bandit does not read."""

    name = "sast"

    def _skip(self, path: Path, rel: str) -> bool:
        parts = rel.replace("\\", "/").split("/")
        if any(seg.lower() in _EXCLUDED_SEGMENTS for seg in parts[:-1]):
            return True
        if parts[:2] == ["src", "test"]:
            return True
        name = parts[-1]
        if _TEST_FILENAME.search(name) or _GENERATED_NAME.search(name):
            return True
        try:
            return path.stat().st_size > _MAX_FILE_BYTES
        except OSError:
            return True

    def scan(self) -> list[RawFinding]:
        findings: list[RawFinding] = []
        for path in sorted(self.repo_path.rglob("*")):
            language = language_of(path)
            if not language or not path.is_file() or self._is_ignored(path):
                continue
            rel = self._relative(path)
            if self._skip(path, rel):
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            findings.extend(self.scan_text(text, language, rel))
        return findings

    def scan_text(self, text: str, language: str, rel: str) -> list[RawFinding]:
        lines = text.splitlines()
        ctx = FileContext(language, lines)
        rules = _RULES_BY_LANGUAGE[language]
        active = [r for r in rules if not (r.file_unless and r.file_unless.search(text))]

        out: list[RawFinding] = []
        reported: dict[str, int] = {}
        for lineno, line in enumerate(lines, start=1):
            if len(line) > _MAX_LINE_CHARS or is_comment(line, language):
                continue
            for rule in active:
                match = rule.pattern.search(line)
                if not match:
                    continue
                if rule.unless and rule.unless.search(line):
                    continue
                # A rule may name the argument that matters; then only that
                # argument's provenance counts, not everything else on the line.
                subject = match.group("arg") if "arg" in rule.pattern.groupindex else line
                tainted = ctx.tainted(subject, lineno)
                if rule.when == "tainted" and not tainted:
                    continue
                if rule.when == "spliced" and not ctx.dynamic(line, values_only=True):
                    continue
                if rule.when == "dynamic" and not (tainted or ctx.dynamic(line)):
                    continue
                last = reported.get(rule.id)
                if rule.when == "tainted" and last is not None and lineno - last <= _SAME_ISSUE_SPAN:
                    # `target = join(dir, name)` then `send(target)`: one issue
                    # traced across two lines, reported once at its first line.
                    reported[rule.id] = lineno
                    continue
                reported[rule.id] = lineno
                out.append(self._finding(rule, language, rel, lineno, line, tainted))
        return out

    def _finding(
        self, rule: Rule, language: str, rel: str, lineno: int, line: str, tainted: bool
    ) -> RawFinding:
        severity = rule.severity
        if tainted and rule.tainted_severity:
            severity = rule.tainted_severity
        description = rule.why
        if tainted and rule.when != "tainted":
            description += "\n\nRequest input reaches this line."
        return RawFinding(
            scanner=self.name,
            severity=severity,
            category=rule.category,
            title=f"{rule.name} ({rule.id})",
            description=description,
            file_path=rel,
            line_start=lineno,
            evidence=line.strip()[:_EVIDENCE_CHARS] or None,
            remediation=f"CWE-{rule.cwe}. {rule.fix}",
            extra={
                "confidence": "high" if tainted and rule.confidence == "medium" else rule.confidence,
                "test_id": rule.id,
                "language": SUPPORTED_LANGUAGES[language],
            },
        )
