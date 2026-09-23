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


# ── Other languages ───────────────────────────────────────────────────────────
#
# The scanner was never language-specific -- an AWS key looks the same in Go as
# in Python -- but its file-extension list and its test-file conventions were,
# so a JavaScript repository with a committed Stripe key reported nothing.

@pytest.mark.parametrize(("filename", "line"), [
    ("app/config.js", f'export const STRIPE_SECRET_KEY = "{LIVE_STRIPE}";'),
    ("app/config.ts", f'const key: string = "{LIVE_STRIPE}";'),
    ("internal/config.go", f'apiKey := "{LIVE_STRIPE}"'),
    ("lib/config.rb", f'STRIPE_KEY = "{LIVE_STRIPE}"'),
    ("src/Config.java", f'String stripeKey = "{LIVE_STRIPE}";'),
    ("src/config.php", f'$stripeKey = "{LIVE_STRIPE}";'),
    ("Config.cs", f'const string StripeKey = "{LIVE_STRIPE}";'),
    ("config.yaml", f'stripe_key: "{LIVE_STRIPE}"'),
    ("main.tf", f'stripe_key = "{LIVE_STRIPE}"'),
])
def test_a_live_key_is_found_in_any_language(tmp_path: Path, filename, line):
    path = tmp_path / filename
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(line + "\n")
    findings = normalize(SecretsScanner(tmp_path).scan())
    assert findings, f"missed a live Stripe key in {filename}"
    assert findings[0].severity == "critical"


@pytest.mark.parametrize("filename", [
    "internal/config_test.go",       # Go
    "app/billing.test.ts",           # JavaScript
    "app/billing.spec.js",
    "lib/billing_spec.rb",           # Ruby
    "src/BillingTest.java",          # Java
    "testdata/fixtures.go",          # Go's fixture directory
])
def test_test_file_conventions_are_recognised_per_language(tmp_path: Path, filename):
    """
    Each ecosystem named its test files differently. A scanner that only knows
    `test_x.py` reads `config_test.go` as production code and reports a fixture
    as a critical leak.
    """
    path = tmp_path / filename
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('fakeKey = "sk_test_4Wq8ZnR2mT6bXvC9sK3jH7dF"\n')
    assert normalize(SecretsScanner(tmp_path).scan()) == [], filename


@pytest.mark.parametrize("filename", ["latest.go", "contest.py", "manifest.json", "attestation.go"])
def test_ordinary_names_containing_test_are_not_treated_as_tests(tmp_path: Path, filename):
    """`latest.go` is not a test file. An earlier pattern thought it was."""
    (tmp_path / filename).write_text(f'key = "{LIVE_STRIPE}"\n')
    findings = normalize(SecretsScanner(tmp_path).scan())
    assert findings and findings[0].severity == "critical", filename


# ── Generated files ───────────────────────────────────────────────────────────

def test_lockfile_hashes_are_not_reported_as_secrets(tmp_path: Path):
    """npm integrity hashes are high-entropy base64 by design, and not secrets."""
    (tmp_path / "package-lock.json").write_text(
        '{"packages": {"node_modules/express": {"version": "4.17.1", "integrity": '
        '"sha512-mHJ9O79RqluphRrcw2X/GTh3k9tVv8YcoyY4Kkh4WDMUYKRZUq0h1o0w2rrrxBqM7g=="}}}'
    )
    assert normalize(SecretsScanner(tmp_path).scan()) == []


def test_a_real_token_inside_a_lockfile_is_still_found(tmp_path: Path):
    """
    Skipping lockfiles wholesale would trade one false positive for a real
    miss: a private registry URL can carry a live token.
    """
    (tmp_path / "package-lock.json").write_text(
        '{"packages": {"node_modules/p": {"resolved": '
        f'"https://{LIVE_PAT}@npm.acme.com/p.tgz"}}}}}}'
    )
    findings = normalize(SecretsScanner(tmp_path).scan())
    assert len(findings) == 1
    assert findings[0].severity == "critical"
    assert LIVE_PAT not in (findings[0].evidence or "")


def test_evidence_from_a_minified_line_is_a_readable_fragment(tmp_path: Path):
    """One line of a bundle can be megabytes. Evidence is stored and rendered."""
    padding = "x" * 20_000
    (tmp_path / "config.js").write_text(f'var a="{padding}",key="{LIVE_STRIPE}",b="{padding}";')
    findings = normalize(SecretsScanner(tmp_path).scan())
    assert findings
    evidence = findings[0].evidence or ""
    assert len(evidence) < 400, len(evidence)
    assert "REDACTED" in evidence
    assert LIVE_STRIPE not in evidence


# ── Precision on real code ────────────────────────────────────────────────────
#
# Found by scanning every package installed in this project — 6,910 findings,
# of which 6,561 were one rule misfiring. The curated corpus could not have
# caught it: these shapes only appear at the scale of real libraries.

@pytest.mark.parametrize(("line", "reported"), [
    # A keyword can be the tail of an unrelated identifier, and the value is
    # what tells them apart.
    ('REVISION_SCRIPT_TOKEN = "REVISION_SCRIPT_FILENAME"', False),
    ('CONTENT_TYPE_TOKEN = "application/json"', False),
    ('SECRET_BACKEND = "app.backends.VaultBackend"', False),
    ('TOKEN_URL = "https://oauth.example.com/token"', False),
    ('AUTH_HEADER_TOKEN = "Authorization"', False),
    # ...and real credentials still get through.
    ('STRIPE_SECRET_KEY = "sk_live_9Kq3ZmT7wR2bXvN8sL5cH1dG"', True),
    ('password = "P@ssw0rd!2024xyz"', True),
    ('api_key = "a8Xk2Lm9Qp4Rt7Vw1Zc5Nb3"', True),
])
def test_the_keyword_rule_judges_the_value_not_the_name(tmp_path: Path, line, reported):
    (tmp_path / "settings.py").write_text(line + "\n")
    findings = normalize(SecretsScanner(tmp_path).scan())
    assert bool(findings) is reported, f"{line} -> {[f.title for f in findings]}"


@pytest.mark.parametrize(("filename", "line", "reported"), [
    # How every library that parses PEM declares the header.
    ("ssh.py", '_SK_START = b"-----BEGIN OPENSSH PRIVATE KEY-----"', False),
    ("pem.py", 'raise ValueError("-----BEGIN PRIVATE KEY----- header missing")', False),
    ("notes.md", "# expects -----BEGIN RSA PRIVATE KEY----- at the top", False),
    # Actual key material: at the start of a line, or with its body inline.
    ("server.pem", "-----BEGIN RSA PRIVATE KEY-----", True),
    ("secrets.json",
     '"tls_key": "-----BEGIN RSA PRIVATE KEY-----\\nMIIEowIBAAKCAQEAxGZ1kQvN3pL8sT2wY6hR9uJ0aB5cD7eF1gH3iK4m\\n"',
     True),
])
def test_a_pem_header_in_a_string_literal_is_not_a_leaked_key(
    tmp_path: Path, filename, line, reported
):
    """Scanning the cryptography, rsa and ecdsa packages reported 26 of these."""
    (tmp_path / filename).write_text(line + "\n")
    titles = [f.title for f in normalize(SecretsScanner(tmp_path).scan())]
    assert any("Private key" in t for t in titles) is reported, titles


def test_a_base64_blob_is_not_an_aws_key(tmp_path: Path):
    """
    Font data in Pillow contained AKIA followed by 16 uppercase characters by
    chance. A real key id is delimited; one inside a longer run is not.
    """
    blob = "QAHAEwAAQAAAAAAAgAHAGQAAQAAAAAAAwAaAKIAAQAAAAAABAAHAM0AAQAAAAAABQA8AU8"
    (tmp_path / "fontdata.py").write_text(f'_DATA = "{blob}"\n')
    titles = [f.title for f in normalize(SecretsScanner(tmp_path).scan())]
    assert not any("AWS" in t for t in titles), titles

    (tmp_path / "real.py").write_text('AWS_ACCESS_KEY_ID = "AKIA3QF7TVN2WXPLKM4D"\n')
    titles = [f.title for f in normalize(SecretsScanner(tmp_path).scan())]
    assert any("AWS" in t for t in titles), titles
