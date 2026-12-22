"""
Scanner interface and shared utilities.

Purpose:
- Defines the standard scanner contract (scan() → raw findings).
- Provides common helpers (path handling, ignore rules, specificity ranking).
"""
from __future__ import annotations

import fnmatch
import hashlib
import os
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Name of the per-repository exclusion file, read from the repo root.
IGNORE_FILENAME = ".vemirixignore"

# Applied to every repository whether or not it ships a .vemirixignore.
# These are directories whose contents are, by construction, not the team's
# code to fix: package manager output, virtualenvs, build artefacts, vendored
# third-party source. Scanning them produces findings nobody can action.
DEFAULT_IGNORES: tuple[str, ...] = (
    ".git/",
    "__pycache__/",
    "node_modules/",
    ".venv/",
    "venv/",
    ".tox/",
    ".nox/",
    ".mypy_cache/",
    ".pytest_cache/",
    ".ruff_cache/",
    "site-packages/",
    "dist/",
    "build/",
    ".eggs/",
    "*.egg-info/",
    "htmlcov/",
    ".next/",
    "vendor/",
    "vendored/",
    "third_party/",
    "thirdparty/",
)


# ── Finding specificity ────────────────────────────────────────────────────
#
# When several detectors fire on the same line of a credential, only the most
# specific one is worth showing. "Stripe Secret Key" tells you what to rotate;
# "high-entropy string" on the same line tells you nothing you did not already
# know, and counting both doubles the apparent size of the backlog.
#
# Higher wins. Used by app.scanners.normalize to collapse per-line duplicates.
SPECIFICITY_NAMED_CREDENTIAL = 30   # matched a vendor's documented key format
SPECIFICITY_STRUCTURAL = 20         # e.g. a PEM block header
SPECIFICITY_KEYWORD_ASSIGNMENT = 10  # `password = "..."`
SPECIFICITY_ENTROPY = 0             # "this string looks random"


@dataclass
class RawFinding:
    """Unprocessed output from any scanner before normalization."""

    # Classification
    scanner: str           # e.g. "secrets", "deps", "sast"
    severity: str          # scanner-native severity string (normalized on ingest)
    category: str          # maps to FindingCategory constants
    confidence: float = 0.8

    # Content
    title: str = ""
    description: str = ""

    # Location
    file_path: str | None = None
    line_start: int | None = None
    line_end: int | None = None

    # Evidence (masked before storage)
    evidence: str | None = None

    # Remediation hint
    remediation: str | None = None

    # CVE info (for dep scanner)
    cve_id: str | None = None
    cvss_score: float | None = None

    # The commit a finding was read from, for findings that exist only in git
    # history. None for everything found in the current checkout.
    commit_sha: str | None = None

    # How precisely this detector identified the issue. See the SPECIFICITY_*
    # constants above; normalization keeps the highest per (file, line).
    specificity: int = SPECIFICITY_ENTROPY

    # Arbitrary extra data (not stored, used during normalization).
    # `confidence` here is the scanner's own high/medium/low judgement and is
    # what normalization turns into the numeric score — see normalize.py.
    extra: dict[str, Any] = field(default_factory=dict)

    def fingerprint(self) -> str:
        """Stable fingerprint for deduplication. Changes when location or rule changes."""
        key = "|".join([
            self.scanner,
            self.category,
            self.title,
            self.file_path or "",
            str(self.line_start or ""),
        ]
        # Appended only when present, so fingerprints of checkout findings are
        # unchanged and keep matching across scans.
        + ([self.commit_sha] if self.commit_sha else []))
        return hashlib.sha256(key.encode()).hexdigest()[:16]


def _virtualenvs(repo_path: Path) -> list[Path]:
    """`env` directories, at the root or one level down, that hold a virtualenv."""
    found = []
    for pattern in ("env", "*/env"):
        for d in repo_path.glob(pattern):
            if (d / "pyvenv.cfg").is_file() or (d / "bin" / "activate").is_file():
                found.append(d)
    return found


class IgnoreRules:
    """
    A small gitignore-style matcher.

    Deliberately not the full gitignore grammar — no dependency, and the parts
    teams actually use in an exclusion file are a narrow subset:

        build/              a directory anywhere in the tree
        /generated/         a directory at the repository root only
        *.min.js            a glob on the file name
        docs/**/sample.py   a path glob
        !docs/real.py       re-include something an earlier rule excluded

    Blank lines and `#` comments are skipped. Later rules win, so a negation
    must come after the rule it overrides, exactly as in gitignore.
    """

    def __init__(self, patterns: tuple[str, ...] | list[str] = ()) -> None:
        self._rules: list[tuple[str, bool, bool, bool]] = []  # (pat, negated, dir_only, anchored)
        self._raw: list[tuple[str, bool]] = []  # (pattern, dir_only)
        for raw in patterns:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            negated = line.startswith("!")
            if negated:
                line = line[1:].strip()
            dir_only = line.endswith("/")
            line = line.rstrip("/")
            anchored = line.startswith("/")
            raw_line = line
            line = line.lstrip("/")
            if line:
                self._rules.append((line, negated, dir_only, anchored))
                if not negated:
                    self._raw.append((raw_line, dir_only))

    @classmethod
    def for_repo(cls, repo_path: Path) -> IgnoreRules:
        """Load DEFAULT_IGNORES plus the repository's own .vemirixignore, if present."""
        patterns: list[str] = list(DEFAULT_IGNORES)
        # A virtualenv is often called `env/`, but so is an Express app's
        # `config/env/` holding its real settings (and secrets). Skip an `env`
        # directory only when it is a virtualenv.
        patterns.extend(f"/{d.relative_to(repo_path).as_posix()}/" for d in _virtualenvs(repo_path))
        ignore_file = repo_path / IGNORE_FILENAME
        try:
            if ignore_file.is_file():
                patterns.extend(ignore_file.read_text(encoding="utf-8", errors="ignore").splitlines())
        except OSError:
            pass
        return cls(patterns)

    def __bool__(self) -> bool:
        return bool(self._rules)

    def glob_excludes(self) -> list[str]:
        """
        The same rules expressed as path globs, for tools that take their own
        exclusion list rather than being asked per file (Bandit, notably).

        Negations are dropped: there is no way to express "exclude this, but
        not that" in a flat glob list, and over-excluding is the safer error
        for a tool whose output we merge with our own.
        """
        globs: list[str] = []
        for pattern, dir_only in self._raw:
            body = pattern.lstrip("/")
            anchored = pattern.startswith("/")
            stem = body if anchored else (body if "/" in body else f"*/{body}")
            if not anchored and "/" in body:
                stem = f"*/{body}"
            if dir_only or "/" in body:
                globs.append(f"{stem}/*")
            if not dir_only:
                globs.append(stem)
        return globs

    def matches(self, rel_path: str) -> bool:
        """True if `rel_path` (repo-relative, forward slashes) should be skipped."""
        rel_path = rel_path.replace("\\", "/").lstrip("/")
        parts = rel_path.split("/")
        decision = False

        for pattern, negated, dir_only, anchored in self._rules:
            if self._match_one(rel_path, parts, pattern, dir_only, anchored):
                decision = not negated
        return decision

    @staticmethod
    def _match_one(
        rel_path: str, parts: list[str], pattern: str, dir_only: bool, anchored: bool
    ) -> bool:
        if "/" in pattern:
            # Path pattern. `**` spans separators; fnmatch's `*` already does,
            # which is wrong for gitignore but harmless for an exclusion list.
            # A directory pattern must also match everything beneath it, so
            # every candidate is tried both bare and with a `/*` suffix.
            candidates = [pattern] if anchored else [pattern, f"*/{pattern}"]
            return any(
                fnmatch.fnmatch(rel_path, c) or fnmatch.fnmatch(rel_path, f"{c}/*")
                for c in candidates
            )

        # Bare name: match any path segment (a directory anywhere in the tree),
        # or the file name itself when the rule is not directory-only.
        segments = parts[:-1] if dir_only else parts
        if anchored:
            segments = segments[:1]
        return any(fnmatch.fnmatch(seg, pattern) for seg in segments)


class ScannerBase(ABC):
    """Base class for all security scanners."""

    name: str = "base"

    def __init__(self, repo_path: Path, ignore: IgnoreRules | None = None) -> None:
        self.repo_path = repo_path
        self.ignore = ignore if ignore is not None else IgnoreRules.for_repo(repo_path)

    @abstractmethod
    def scan(self) -> list[RawFinding]:
        """Run the scanner and return raw findings."""
        ...

    def _relative(self, abs_path: str | Path) -> str:
        """Return path relative to repo root for cleaner output."""
        try:
            return str(Path(abs_path).relative_to(self.repo_path))
        except ValueError:
            return str(abs_path)

    def _is_ignored(self, abs_path: str | Path) -> bool:
        """True when the repository's ignore rules exclude this path."""
        return self.ignore.matches(self._relative(abs_path))


# Variables a tool that reads a customer's repository may see. The worker's own
# environment holds the database URL, the encryption keys and the AI provider
# keys; git, Bandit and Node parse attacker-controlled files, so a parser bug
# must not hand those over. Proxy and CA settings stay so outbound fetches
# (git clone) still work behind a corporate proxy.
_TOOL_ENV_KEYS = (
    "PATH", "HOME", "LANG", "LC_ALL", "TZ", "TMPDIR",
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "GIT_SSL_CAINFO",
)


def tool_env(**extra: str) -> dict[str, str]:
    """A minimal environment for a subprocess that reads repository content."""
    env = {k: os.environ[k] for k in _TOOL_ENV_KEYS if k in os.environ}
    env.update(extra)
    return env
