"""
Git history secrets scanner.

Purpose:
- Finds credentials that were committed and later removed from the code, but
  are still readable in the repository's history.

Deleting a key from the code does not take it out of the repository. Every
clone, fork and CI cache still holds the commit, and `git log -p` prints it.
That is the most common way a secret stays live after someone "fixed" it, and
the tree scanner cannot see it, because it only reads the checkout.

How it works: walk `git log -p` over the scanned window, run the same line
rules the tree scanner uses over every *added* line, and keep one finding per
credential value — the oldest commit that introduced it. A value that is still
present in the current tree is skipped: the tree scanner already reports it,
at its current location, which is where the fix starts.

Deliberately narrower than the tree scanner in one way: entropy-only matches
are not reported from history. "A string that looked random, three years ago,
in a file that no longer exists" is not something anyone can triage, and on
real repositories it is most of what a history walk turns up.
"""
from __future__ import annotations

import re
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

from app.core.logging import get_logger
from app.scanners.base import SPECIFICITY_ENTROPY, IgnoreRules, RawFinding, ScannerBase
from app.scanners.python.secrets import SecretsScanner, should_scan_path

logger = get_logger(__name__)

# Commit header marker. NUL cannot appear in a text diff line, so it cannot be
# confused with file content. Passed to git as its %x escapes, because a NUL
# cannot go in a command-line argument.
_COMMIT_MARK = "\x00commit\x00"
_FIELD_SEP = "\x1f"
_FORMAT = "%x00commit%x00" + "%x1f".join(("%H", "%an", "%aI", "%s"))
_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")

# Added lines longer than this are minified bundles or data blobs. The tree
# scanner's generated-file rules do not apply to paths that no longer exist,
# so this is the cheap stand-in.
_MAX_LINE = 4_000


@dataclass
class _Commit:
    sha: str
    author: str
    date: str
    subject: str


@dataclass
class _Hit:
    finding: RawFinding
    commit: _Commit
    commits_seen: set[str] = field(default_factory=set)


class GitHistorySecretsScanner(ScannerBase):
    name = "secrets_history"

    def __init__(
        self,
        repo_path: Path,
        ignore: IgnoreRules | None = None,
        *,
        max_commits: int = 200,
        timeout_seconds: int = 120,
        live_digests: set[str] | None = None,
    ) -> None:
        super().__init__(repo_path, ignore)
        self.max_commits = max_commits
        self.timeout_seconds = timeout_seconds
        # Digests of credentials found in the current tree. Computed here when
        # the caller does not already have them.
        self._live_digests = live_digests
        self._lines = SecretsScanner(repo_path, ignore=self.ignore)

    def scan(self) -> list[RawFinding]:
        if self.max_commits <= 0 or not (self.repo_path / ".git").exists():
            return []

        live = self._live_digests
        if live is None:
            live = {
                f.extra["value_digest"]
                for f in self._lines.scan()
                if "value_digest" in f.extra
            }

        hits: dict[str, _Hit] = {}
        try:
            for commit, path, lineno, line in self._added_lines():
                for f in self._lines.scan_line(line, lineno, path, use_entropy=False):
                    if f.specificity <= SPECIFICITY_ENTROPY:
                        continue
                    digest = f.extra.get("value_digest")
                    if not digest or digest in live:
                        continue
                    hit = hits.get(digest)
                    # `git log` lists newest first, so the last sighting is the
                    # commit that introduced the value.
                    if hit is None:
                        hit = hits[digest] = _Hit(finding=f, commit=commit)
                    else:
                        hit.finding, hit.commit = f, commit
                    hit.commits_seen.add(commit.sha)
        except (OSError, subprocess.SubprocessError) as e:
            logger.warning("Git history scan stopped early", error=str(e))

        return [self._as_history(h) for h in hits.values()]

    # ── git ────────────────────────────────────────────────────────────────

    def _added_lines(self):
        """Yield (commit, path, line number in that commit, text) for every added line."""
        cmd = [
            "git", "-C", str(self.repo_path),
            "-c", "core.quotepath=off",
            "log", "-p", "--no-color", "--no-ext-diff", "--no-textconv",
            "--unified=0", "--diff-filter=AMRC", "--find-renames",
            f"--max-count={self.max_commits}",
            f"--format={_FORMAT}",
            "HEAD",
        ]
        proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, encoding="utf-8", errors="replace",
        )
        deadline = time.monotonic() + self.timeout_seconds
        try:
            for item in self._parse(proc.stdout):  # type: ignore[arg-type]
                if time.monotonic() > deadline:
                    logger.warning(
                        "Git history scan hit its time budget; history beyond this point unscanned",
                        commit=item[0].sha,
                    )
                    return
                yield item
            proc.wait()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    def _parse(self, stream):
        commit: _Commit | None = None
        path: str | None = None
        in_header = False
        lineno = 0

        for raw in stream:
            line = raw.rstrip("\n")
            if line.startswith(_COMMIT_MARK):
                sha, author, date, subject = (line[len(_COMMIT_MARK):].split(_FIELD_SEP, 3) + [""] * 3)[:4]
                commit = _Commit(sha=sha, author=author, date=date, subject=subject)
                path = None
                continue
            if line.startswith("diff --git "):
                in_header, path = True, None
                continue
            if in_header and not line.startswith("@@"):
                # index, mode, rename and ---/+++ lines. Only +++ matters: it
                # names the file as it exists after this commit.
                if line.startswith("+++ "):
                    target = line[4:]
                    path = target[2:] if target.startswith("b/") else None
                    if path is not None and (
                        not should_scan_path(Path(path)) or self.ignore.matches(path)
                    ):
                        path = None
                continue
            if line.startswith("@@"):
                in_header = False
                m = _HUNK.match(line)
                lineno = int(m.group(1)) if m else 0
                continue
            if commit is None or path is None:
                continue
            if line.startswith("+"):
                if len(line) <= _MAX_LINE:
                    yield commit, path, lineno, line[1:]
                lineno += 1

    # ── output ─────────────────────────────────────────────────────────────

    def _as_history(self, hit: _Hit) -> RawFinding:
        f, c = hit.finding, hit.commit
        short = c.sha[:12]
        name = f.title.removesuffix(" detected")
        spread = (
            f" It appears in {len(hit.commits_seen)} commits in the scanned history."
            if len(hit.commits_seen) > 1 else ""
        )
        description = (
            f"A {name} was committed in {short} ({c.date[:10]}, \"{c.subject[:80]}\") "
            f"and is no longer in the current code, but it is still in the "
            f"repository's git history. Anyone with a clone can read it with "
            f"`git show {short}`.{spread}"
        )
        # Keep any severity note the line rules added (one non-live signal).
        _, sep, note = f.description.partition("\n\n")
        if sep:
            description += "\n\n" + note

        return RawFinding(
            scanner=self.name,
            severity=f.severity,
            category=f.category,
            title=f"{name} in git history",
            description=description,
            file_path=f.file_path,
            line_start=f.line_start,
            evidence=f.evidence,
            remediation=(
                "Rotate or revoke this credential now: removing it from the code did "
                "not make it secret again. Then, if the repository is shared, consider "
                "rewriting history (git filter-repo or BFG) — but rotation is what "
                "actually closes the hole, because existing clones and forks keep the "
                "old commits."
            ),
            specificity=f.specificity,
            commit_sha=c.sha,
            extra=dict(f.extra),
        )
