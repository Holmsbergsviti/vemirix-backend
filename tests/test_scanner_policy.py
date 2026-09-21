"""
Tests for the scanner exclusion and suppression policy.

These cover the rules documented in docs/scanning.md — the ones that decide
whether a user keeps the tool switched on. The labelled corpus in evals/ scores
them end to end; these are the fast unit-level checks with no Bandit dependency.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from app.scanners.base import DEFAULT_IGNORES, IgnoreRules
from app.scanners.normalize import normalize
from app.scanners.python.secrets import SecretsScanner, _looks_like_prose, _non_live_signals

LIVE_STRIPE = "sk_live_9Kq3ZmT7wR2bXvN8sL5cH1dG"
LIVE_PAT = "ghp_7Bn2QwE9rT4yU6iO1pA3sD5fG8hJ0kL2zX4c"


# ── Ignore rules ──────────────────────────────────────────────────────────────

@pytest.mark.parametrize(("patterns", "path", "expected"), [
    (["build/"], "build/x.py", True),
    (["build/"], "a/b/build/x.py", True),
    (["/generated/"], "generated/x.py", True),
    (["/generated/"], "a/generated/x.py", False),      # anchored to the root
    (["*.min.js"], "static/app.min.js", True),
    (["evals/corpus/"], "evals/corpus/live/config.py", True),
    (["evals/corpus/"], "evals/run_eval.py", False),
    (["docs/", "!docs/real.py"], "docs/real.py", False),  # negation re-includes
    ([], "app/main.py", False),
])
def test_ignore_rules(patterns, path, expected):
    assert IgnoreRules(patterns).matches(path) is expected


def test_default_ignores_cover_unactionable_trees():
    rules = IgnoreRules(DEFAULT_IGNORES)
    for path in ("node_modules/pkg/i.js", "vendor/bundled.py", ".venv/lib/x.py", "dist/out.py"):
        assert rules.matches(path), path
    assert not rules.matches("app/main.py")


def test_ignore_file_is_read_from_the_repo_root(tmp_path: Path):
    (tmp_path / ".vemirixignore").write_text("# comment\n\nsecrets_corpus/\n")
    rules = IgnoreRules.for_repo(tmp_path)
    assert rules.matches("secrets_corpus/planted.py")
    assert rules.matches("node_modules/x.js")          # defaults still apply
    assert not rules.matches("app/config.py")


# ── Non-live signals ──────────────────────────────────────────────────────────

def test_live_credential_has_no_signals():
    assert _non_live_signals(LIVE_STRIPE, "STRIPE_SECRET_KEY", "app/config.py") == []


@pytest.mark.parametrize(("value", "identifier", "path"), [
    ("sk_test_4Wq8ZnR2mT6bXvC9sK3jH7dF", "FAKE_STRIPE_KEY", "tests/test_billing.py"),
    ("ghp_" + "0" * 36, "FAKE_TOKEN", "tests/test_billing.py"),
    ("AKIAXXXXXXXXXXXXXXXX", "AWS_ACCESS_KEY_ID", ".env.example"),
])
def test_placeholders_accumulate_at_least_two_signals(value, identifier, path):
    assert len(_non_live_signals(value, identifier, path)) >= 2


def test_one_signal_is_not_enough_to_stay_quiet(tmp_path: Path):
    """A real key in a test directory is still a real leaked key."""
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_client.py").write_text(f'STRIPE_SECRET_KEY = "{LIVE_STRIPE}"\n')
    findings = normalize(SecretsScanner(tmp_path).scan())
    assert len(findings) == 1
    assert findings[0].severity == "low"          # downgraded, not dropped
    assert "non-production" in findings[0].description


def test_documented_example_is_suppressed_on_its_own(tmp_path: Path):
    """Not a heuristic: this exact string is published by AWS and grants nothing."""
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "config.py").write_text('AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"\n')
    assert normalize(SecretsScanner(tmp_path).scan()) == []


# ── Entropy gates ─────────────────────────────────────────────────────────────

@pytest.mark.parametrize("value", [
    "abcdefghijklmnopqrstuvwxyz",                    # no digits
    "ABPersonViewController",                        # word-shaped
    "NFCISO15693ReadMultipleBlocksConfiguration",    # word-shaped, has digits
])
def test_word_shaped_strings_are_not_credentials(value):
    assert _looks_like_prose(value)


@pytest.mark.parametrize("value", [LIVE_STRIPE, LIVE_PAT, "AKIA3QF7TVN2WXPLKM4D"])
def test_real_credentials_are_not_mistaken_for_words(value):
    assert not _looks_like_prose(value)


# ── Coverage of file types ────────────────────────────────────────────────────

def test_private_key_files_are_scanned(tmp_path: Path):
    """A committed private key was invisible until .pem was added to the scan set."""
    (tmp_path / "server.pem").write_text(
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAxGZ1kQvN3pL8sT2wY6hR9uJ0\n"
        "-----END RSA PRIVATE KEY-----\n"
    )
    findings = normalize(SecretsScanner(tmp_path).scan())
    assert any("Private key" in f.title for f in findings)


def test_ignored_paths_are_never_read(tmp_path: Path):
    (tmp_path / ".vemirixignore").write_text("fixtures/\n")
    (tmp_path / "fixtures").mkdir()
    (tmp_path / "fixtures" / "config.py").write_text(f'STRIPE_SECRET_KEY = "{LIVE_STRIPE}"\n')
    assert normalize(SecretsScanner(tmp_path).scan()) == []
