"""
Read-only view of a cloned repository for an agent.

Everything the model sees of the repository goes through here, so this is where
the rails are:

- Paths are resolved and must stay inside the clone. `..`, absolute paths and
  symlinks pointing out of the checkout are refused, not followed.
- The repository's ignore rules apply, so vendored and generated code the
  scanners skip is not read either.
- Output is masked with the credential masks before it leaves the worker. A
  key committed next to the code being triaged must not be sent to a model
  provider.
- Every read is bounded in lines and bytes, and every search in matches.
"""
from __future__ import annotations

import fnmatch
import re
from pathlib import Path

from app.scanners.base import IgnoreRules
from app.scanners.normalize import mask_source

MAX_FILE_BYTES = 1_000_000
MAX_READ_LINES = 200
MAX_SEARCH_MATCHES = 40
MAX_LINE_CHARS = 300


class WorkspaceError(Exception):
    """A tool request the workspace refuses. The message is shown to the model."""


class RepoWorkspace:
    def __init__(self, root: Path, ignore: IgnoreRules | None = None) -> None:
        self.root = root.resolve()
        self.ignore = ignore if ignore is not None else IgnoreRules.for_repo(self.root)
        self._lines: dict[str, list[str]] = {}
        # Files whose contents the model has been shown, by read or in a brief.
        self.seen: set[str] = set()

    # ── Paths ──────────────────────────────────────────────────────────────

    def resolve(self, rel_path: str) -> tuple[str, Path]:
        """Normalise a model-supplied path. Returns (repo-relative path, absolute path)."""
        cleaned = (rel_path or "").strip().replace("\\", "/")
        if cleaned.startswith("/") or re.match(r"^[A-Za-z]:", cleaned):
            raise WorkspaceError(f"Use a path relative to the repository root, not {rel_path!r}.")
        while cleaned.startswith("./"):
            cleaned = cleaned[2:]
        if not cleaned:
            raise WorkspaceError(f"Use a path relative to the repository root, not {rel_path!r}.")
        target = (self.root / cleaned).resolve()
        try:
            rel = target.relative_to(self.root).as_posix()
        except ValueError:
            raise WorkspaceError(f"{rel_path!r} is outside the repository.") from None
        if self.ignore.matches(rel):
            raise WorkspaceError(f"{rel} is excluded from scanning (vendored, generated or ignored).")
        if not target.is_file():
            raise WorkspaceError(f"No such file: {rel}")
        return rel, target

    def lines(self, rel_path: str) -> list[str]:
        """The file's lines, unmasked, for checking the model's claims against. Never sent out."""
        rel, target = self.resolve(rel_path)
        if rel not in self._lines:
            if target.stat().st_size > MAX_FILE_BYTES:
                raise WorkspaceError(f"{rel} is too large to read.")
            raw = target.read_bytes()
            if b"\0" in raw[:8192]:
                raise WorkspaceError(f"{rel} is a binary file.")
            self._lines[rel] = raw.decode("utf-8", errors="replace").splitlines()
        return self._lines[rel]

    def forget(self, rel_path: str) -> None:
        """Drop a file's cached lines after it was edited on disk."""
        self._lines.pop(rel_path, None)

    # ── What the model sees ────────────────────────────────────────────────

    def excerpt(self, rel_path: str, start: int, end: int) -> str:
        """Numbered, masked lines start..end (1-based, inclusive)."""
        rel, _ = self.resolve(rel_path)
        lines = self.lines(rel)
        if not lines:
            return f"{rel} is empty."
        start = max(1, start)
        end = min(len(lines), end, start + MAX_READ_LINES - 1)
        if start > len(lines):
            raise WorkspaceError(f"{rel} has only {len(lines)} lines.")
        self.seen.add(rel)
        width = len(str(end))
        body = "\n".join(
            f"{n:>{width}}  {_clip(lines[n - 1])}" for n in range(start, end + 1)
        )
        more = f"\n[{rel} continues to line {len(lines)}]" if end < len(lines) else ""
        return mask_source(body) + more

    def search(self, pattern: str, path_glob: str | None = None) -> str:
        try:
            regex = re.compile(pattern)
        except re.error as e:
            raise WorkspaceError(f"Invalid regular expression: {e}") from None
        hits: list[str] = []
        for path in sorted(self.root.rglob("*")):
            if not path.is_file() or path.is_symlink():
                continue
            rel = path.relative_to(self.root).as_posix()
            if self.ignore.matches(rel) or (path_glob and not fnmatch.fnmatch(rel, path_glob)):
                continue
            try:
                lines = self.lines(rel)
            except WorkspaceError:
                continue
            for n, line in enumerate(lines, 1):
                if regex.search(line):
                    hits.append(f"{rel}:{n}: {_clip(line.strip())}")
                    if len(hits) >= MAX_SEARCH_MATCHES:
                        return mask_source("\n".join(hits)) + "\n[more matches not shown; narrow the search]"
        return mask_source("\n".join(hits)) if hits else "No matches."

    def files(self, path_glob: str | None = None) -> list[str]:
        out = []
        for path in sorted(self.root.rglob("*")):
            if not path.is_file() or path.is_symlink():
                continue
            rel = path.relative_to(self.root).as_posix()
            if self.ignore.matches(rel) or (path_glob and not fnmatch.fnmatch(rel, path_glob)):
                continue
            out.append(rel)
        return out


def _clip(line: str) -> str:
    return line if len(line) <= MAX_LINE_CHARS else line[:MAX_LINE_CHARS] + " …"
