"""
Static security analyzer (SAST).

Python goes through Bandit; JavaScript/TypeScript, Go, Java, Ruby, PHP and C#
through the rule-based scanner in app.scanners.polyglot. Languages neither
reads are reported as a coverage gap rather than silently skipped.

Purpose:
- Finds insecure coding patterns (dangerous functions, weak configs, risky flows).
- Produces high-confidence findings with evidence and locations.

Wraps Bandit. Two things are deliberately not passed through unchanged:

- Checks that fire on correct code (see _SKIP_TESTS). A tool that flags the
  secure form of a call teaches developers to ignore it.
- Bandit's severity, where it is a generic default rather than a judgement
  about a web service (see _SEVERITY_OVERRIDES). Bandit rates SQL injection
  MEDIUM; in a multi-tenant API it is the most exploitable thing in the file.
"""
from __future__ import annotations

import json
import subprocess

from app.scanners.base import RawFinding, ScannerBase
from app.scanners.polyglot import SUPPORTED_LANGUAGES, PolyglotSASTScanner

# Bandit severity/confidence → canonical mapping
_SEV_MAP = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
_CONF_MAP = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}

_HARDCODED_PASSWORD_REASON = (
    "hardcoded password — the secrets scanner owns this detection and does it "
    "better: it has the value and the identifier, so it can tell a credential "
    "from a placeholder, a test fixture or a documented example. Bandit sees "
    "only that a string sits next to a password-ish name, which is why it "
    "reports rich's emoji table entry `\"secret\": \"\u3299\"` as a hardcoded "
    "password. Keeping both also meant every real credential was reported twice."
)

# Checks disabled outright, each for a stated reason.
_SKIP_TESTS: dict[str, str] = {
    "B101": "assert_used — pytest suites are built on assert; the signal is zero.",
    "B404": "import_subprocess — importing the module is not a finding.",
    "B603": (
        "subprocess_without_shell_equals_true — fires on subprocess.run([...]), "
        "which is the recommended secure form. Flagging it punishes the fix."
    ),
    "B607": (
        "start_process_with_partial_path — PATH hygiene, not a security boundary, "
        "and it lands on the same line as B603 so a single safe call is reported "
        "three times. Reinstate when there is an info-severity tier that does not "
        "inflate the backlog."
    ),
    "B105": _HARDCODED_PASSWORD_REASON,
    "B106": _HARDCODED_PASSWORD_REASON,
    "B107": _HARDCODED_PASSWORD_REASON,
}

# Where Bandit's default severity does not match exploitability in a service.
_SEVERITY_OVERRIDES: dict[str, tuple[str, str]] = {
    # test_id: (severity, why)
    "B608": ("high", "SQL built by string interpolation is directly exploitable in a multi-tenant service."),
    "B113": ("low", "A missing request timeout is a robustness concern, not a security boundary."),
}

# Bandit test IDs → friendly category overrides
_CATEGORY_MAP: dict[str, str] = {
    "B108": "configuration",  # probable temp file
    "B113": "sast",   # request without timeout
    "B201": "configuration",  # flask debug true
    "B501": "configuration",  # ssl verify disabled
    "B502": "configuration",  # ssl with bad version
    "B601": "sast",   # paramiko
    "B602": "sast",   # subprocess shell=True
    "B604": "sast",   # function call with shell
    "B605": "sast",   # os.system
    "B606": "sast",   # os.popen
    "B608": "sast",   # SQL injection
    "B701": "sast",   # jinja2 autoescape disabled
    "B703": "sast",   # django mark_safe
}

# Applied on top of the repository's own ignore rules. Test directories are
# excluded here (but not in the secrets scanner) because a Bandit finding in a
# test is about the test's own code, which is not shipped — whereas a real
# credential in a test file is still a real leaked credential.
_BASE_EXCLUDES = (
    "*/tests/*", "*/test/*", "*/__tests__/*", "*/spec/*",
    "*/migrations/*", "*/.git/*", "*/__pycache__/*",
)


# Source extensions no static analyser here reads, and what to call them.
# Secrets and dependency scanning cover these languages; static analysis does
# not, and a report that simply omits them looks like a clean bill of health
# for code that was never read. Python is Bandit's; JavaScript/TypeScript, Go,
# Java, Ruby, PHP and C# are the polyglot scanner's.
_UNANALYSED_LANGUAGES: dict[str, str] = {
    ".rs": "Rust", ".kt": "Kotlin", ".kts": "Kotlin", ".scala": "Scala",
    ".swift": "Swift", ".c": "C", ".h": "C", ".cc": "C++", ".cpp": "C++",
    ".hpp": "C++", ".m": "Objective-C", ".mm": "Objective-C",
    ".ex": "Elixir", ".exs": "Elixir", ".dart": "Dart",
}

# Below this many files a language is incidental -- a build script, a stray
# helper -- and saying so would be noise rather than information.
_COVERAGE_THRESHOLD = 5


def _analysed_languages() -> str:
    names = ["Python", *SUPPORTED_LANGUAGES.values()]
    return ", ".join(names[:-1]) + " and " + names[-1]


class SASTScanner(ScannerBase):
    name = "sast"

    def _coverage_gap(self) -> RawFinding | None:
        """
        Report the languages present in this repository that static analysis
        did not read.

        Silence is the wrong answer here. A Go service scanned by Vemirix today
        gets its secrets and its dependencies checked and none of its code, and
        the difference between "no findings" and "not looked at" is the whole
        question the user is asking.
        """
        counts: dict[str, int] = {}
        for path in self.repo_path.rglob("*"):
            if not path.is_file() or self._is_ignored(path):
                continue
            language = _UNANALYSED_LANGUAGES.get(path.suffix.lower())
            if language:
                counts[language] = counts.get(language, 0) + 1

        present = sorted(
            ((lang, n) for lang, n in counts.items() if n >= _COVERAGE_THRESHOLD),
            key=lambda item: -item[1],
        )
        if not present:
            return None

        listed = ", ".join(f"{lang} ({n} files)" for lang, n in present)
        return RawFinding(
            scanner=self.name,
            severity="info",
            category="other",
            title="Static analysis did not cover every language in this repository",
            description=(
                "Vemirix checked this repository for leaked credentials and vulnerable "
                "dependencies in every language it contains. Static analysis of the code "
                f"itself currently supports {_analysed_languages()}, so the following "
                "was not read:\n\n"
                f"{listed}.\n\n"
                "This is stated rather than left out because an absence of findings for "
                "a language reads as an absence of problems, and here it means the code "
                "was never analysed."
            ),
            file_path=None,
            remediation=(
                "Nothing to fix. Static analysis for these languages is on the roadmap; "
                "until then, treat this repository's code-level results as covering only "
                "the languages above."
            ),
            extra={"confidence": "high"},
        )

    def _excludes(self) -> str:
        seen: list[str] = []
        for pattern in (*_BASE_EXCLUDES, *self.ignore.glob_excludes()):
            if pattern not in seen:
                seen.append(pattern)
        return ",".join(seen)

    def scan(self) -> list[RawFinding]:
        findings = self._scan_bandit()
        findings.extend(PolyglotSASTScanner(self.repo_path, ignore=self.ignore).scan())
        gap = self._coverage_gap()
        if gap:
            findings.append(gap)
        return findings

    def _scan_bandit(self) -> list[RawFinding]:
        findings: list[RawFinding] = []

        try:
            result = subprocess.run(
                [
                    "bandit", "-r", str(self.repo_path),
                    "-f", "json", "--quiet",
                    "--skip", ",".join(sorted(_SKIP_TESTS)),
                    "--exclude", self._excludes(),
                ],
                capture_output=True,
                text=True,
                timeout=120,
            )
            raw = result.stdout
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return []

        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return []

        for issue in data.get("results", []):
            test_id: str = issue.get("test_id", "")
            category = _CATEGORY_MAP.get(test_id, "sast")
            severity = _SEV_MAP.get(issue.get("issue_severity", "MEDIUM"), "medium")
            confidence = _CONF_MAP.get(issue.get("issue_confidence", "MEDIUM"), "medium")

            file_path = issue.get("filename", "")
            rel = self._relative(file_path) if file_path else None

            # Bandit is given the same exclusions, but its glob dialect is not
            # ours; re-check so a repository's .vemirixignore is authoritative.
            if rel and self.ignore.matches(rel):
                continue

            text = issue.get("issue_text", "")
            override = _SEVERITY_OVERRIDES.get(test_id)
            if override:
                severity, why = override
                text = f"{text}\n\nSeverity set by Vemirix: {why}"

            line = issue.get("line_number")
            code = issue.get("code", "").strip()
            test_name = issue.get("test_name", "")
            cwe = issue.get("issue_cwe", {})

            remediation = issue.get("more_info", "")
            if cwe:
                remediation = f"CWE-{cwe.get('id', '')}. {remediation} See: {cwe.get('link', '')}"

            findings.append(RawFinding(
                scanner=self.name,
                severity=severity,
                category=category,
                title=f"{test_name} ({test_id})",
                description=text,
                file_path=rel,
                line_start=line,
                evidence=code[:300] if code else None,
                remediation=remediation or None,
                extra={"confidence": confidence, "test_id": test_id},
            ))

        return findings
