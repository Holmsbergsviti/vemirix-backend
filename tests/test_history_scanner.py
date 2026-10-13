"""
Tests for the git-history secrets scanner.

Each test builds a small real repository with `git`, because the parsing of
`git log -p` output is the part most likely to be wrong and the part a mock
would hide.
"""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from app.scanners.history import GitHistorySecretsScanner
from app.scanners.normalize import normalize
from app.scanners.python.secrets import SecretsScanner

LIVE_STRIPE = "sk_live_9Kq3ZmT7wR2bXvN8sL5cH1dG"
LIVE_PAT = "ghp_7Bn2QwE9rT4yU6iO1pA3sD5fG8hJ0kL2zX4c"
LIVE_AWS = "AKIA3QF7TVN2WXPLKM4D"


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True,
    ).stdout.strip()


class _Repo:
    """A throwaway repository that tests write commits into."""

    def __init__(self, path: Path) -> None:
        self.path = path
        _git(path, "init", "-q", "-b", "main")
        _git(path, "config", "user.email", "dev@example.com")
        _git(path, "config", "user.name", "Dev")
        _git(path, "config", "commit.gpgsign", "false")

    def __truediv__(self, rel: str) -> Path:
        return self.path / rel

    def __str__(self) -> str:
        return str(self.path)

    def commit(self, files: dict[str, str | None], message: str) -> str:
        for rel, content in files.items():
            target = self.path / rel
            if content is None:
                target.unlink()
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content)
        _git(self.path, "add", "-A")
        _git(self.path, "commit", "-q", "-m", message)
        return _git(self.path, "rev-parse", "HEAD")


@pytest.fixture
def repo(tmp_path: Path) -> _Repo:
    return _Repo(tmp_path)


def _scan(repo: _Repo | Path, **kw) -> list:
    return GitHistorySecretsScanner(getattr(repo, "path", repo), **kw).scan()


def test_removed_secret_is_reported_at_the_commit_that_added_it(repo):
    first = repo.commit({"app/config.py": "import os\n\nSTRIPE = 'x'\n"}, "init")
    added = repo.commit({"app/config.py": f"import os\n\nSTRIPE = '{LIVE_STRIPE}'\n"}, "add billing")
    repo.commit({"app/config.py": "import os\n\nSTRIPE = os.environ['STRIPE']\n"}, "use env")

    findings = _scan(repo)

    assert len(findings) == 1
    f = findings[0]
    assert f.title == "Stripe Secret Key in git history"
    assert f.file_path == "app/config.py"
    assert f.line_start == 3
    assert f.commit_sha == added != first
    assert f.severity == "critical"
    assert added[:12] in f.description
    assert LIVE_STRIPE not in (f.evidence or "")


def test_secret_still_in_the_tree_is_left_to_the_tree_scanner(repo):
    repo.commit({"app/config.py": f"TOKEN = '{LIVE_PAT}'\n"}, "add")
    # Moved, not removed: still live, still reported by the checkout scan.
    repo.commit({"app/config.py": None, "app/settings.py": f"TOKEN = '{LIVE_PAT}'\n"}, "move")

    assert _scan(repo) == []
    assert len(normalize(SecretsScanner(repo.path).scan())) == 1


def test_one_secret_across_many_commits_is_one_finding(repo):
    first = repo.commit({"a.py": f"KEY = '{LIVE_AWS}'\n"}, "one")
    repo.commit({"b.py": f"KEY = '{LIVE_AWS}'\n"}, "two")
    repo.commit({"c.py": f"OTHER_KEY = '{LIVE_AWS}'\n"}, "three")
    repo.commit({"a.py": None, "b.py": None, "c.py": None, "d.py": "x = 1\n"}, "clean up")

    findings = _scan(repo)

    assert len(findings) == 1
    assert findings[0].commit_sha == first
    assert findings[0].file_path == "a.py"
    assert "3 commits" in findings[0].description


def test_rotated_key_on_the_same_line_reports_both(repo):
    repo.commit({"app/config.py": f"STRIPE = '{LIVE_STRIPE}'\n"}, "old key")
    new_key = "sk_live_4Hd8PqW2mZ6tY1xR7cV3nB5k"
    repo.commit({"app/config.py": f"STRIPE = '{new_key}'\n"}, "rotate")

    tree = SecretsScanner(repo.path).scan()
    history = _scan(repo)
    canonical = normalize(tree + history)

    assert len(history) == 1
    # Same file and line, different credentials: both must survive dedup.
    assert len(canonical) == 2
    assert {c.commit_sha is None for c in canonical} == {True, False}


def test_entropy_only_matches_are_not_reported_from_history(repo):
    repo.commit({"app/ids.py": "SALT = 'q8Zr3VnK2mXw9TbY7pLc4HdF6sJg1Ea5'\n"}, "add")
    repo.commit({"app/ids.py": "SALT = None\n"}, "remove")

    assert _scan(repo) == []


def test_ignored_and_unscanned_paths_are_skipped(repo):
    (repo / ".vemirixignore").write_text("fixtures/\n")
    repo.commit({
        "fixtures/keys.py": f"KEY = '{LIVE_AWS}'\n",
        "notes/readme.md": f"token {LIVE_PAT}\n",
    }, "add")
    repo.commit({"fixtures/keys.py": None, "notes/readme.md": None, "x.py": "x = 1\n"}, "remove")

    assert _scan(repo) == []


def test_lines_that_look_like_diff_headers_are_content(repo):
    # An added line that itself starts with "++" must not be read as a header,
    # and line numbers must stay right after it.
    repo.commit({"run.sh": "#!/bin/sh\n"}, "init")
    repo.commit({"run.sh": f"#!/bin/sh\n++ b/x\nexport TOKEN='{LIVE_PAT}'\n"}, "add")
    repo.commit({"run.sh": "#!/bin/sh\n"}, "remove")

    findings = _scan(repo)

    assert [(f.file_path, f.line_start) for f in findings] == [("run.sh", 3)]


def test_history_window_is_bounded(repo):
    repo.commit({"app/config.py": f"KEY = '{LIVE_AWS}'\n"}, "add")
    repo.commit({"app/config.py": "KEY = None\n"}, "remove")
    repo.commit({"x.py": "x = 1\n"}, "unrelated")

    assert _scan(repo, max_commits=2) == []
    assert len(_scan(repo, max_commits=3)) == 1
    assert _scan(repo, max_commits=0) == []


def test_not_a_git_repository(tmp_path):
    (tmp_path / "a.py").write_text(f"KEY = '{LIVE_AWS}'\n")
    assert _scan(tmp_path) == []


def test_shallow_clone_scans_the_window_it_has(repo, tmp_path_factory):
    repo.commit({"app/config.py": "x = 1\n"}, "one")
    repo.commit({"app/config.py": f"KEY = '{LIVE_AWS}'\n"}, "two")
    repo.commit({"app/config.py": "KEY = None\n"}, "three")
    clone = tmp_path_factory.mktemp("clone") / "r"
    subprocess.run(
        ["git", "clone", "-q", "--depth=2", f"file://{repo}", str(clone)],
        check=True, capture_output=True,
    )

    findings = _scan(clone)

    assert len(findings) == 1
    assert findings[0].title == "AWS Access Key ID in git history"
