"""
Python repo secrets scanner.

Purpose:
- Detects leaked credentials (API keys, tokens, passwords) in code/config files.
- Outputs raw findings with file/line + masked evidence for normalization.

On precision: a secrets scanner that cries wolf gets muted, and a muted scanner
finds nothing. The `_non_live_signals` block below is what keeps this one
credible — it looks for independent reasons to believe a matched string is not
a live credential, and requires two of them before staying quiet. One signal
alone only lowers the severity, because any single signal can be wrong: real
keys do get committed to test directories, and a variable called
FAKE_STRIPE_KEY can still hold a real one.
"""
from __future__ import annotations

import hashlib
import math
import re
from pathlib import Path

from app.scanners.base import (
    SPECIFICITY_ENTROPY,
    SPECIFICITY_KEYWORD_ASSIGNMENT,
    SPECIFICITY_NAMED_CREDENTIAL,
    SPECIFICITY_STRUCTURAL,
    RawFinding,
    ScannerBase,
)

# File extensions to scan
_SCAN_EXTENSIONS = {
    # Python
    ".py", ".pyi", ".pyx",
    # JavaScript / TypeScript
    ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte",
    # Go, Rust, JVM, .NET, Ruby, PHP, and the rest
    ".go", ".rs", ".java", ".kt", ".kts", ".scala", ".groovy",
    ".cs", ".fs", ".vb", ".rb", ".rake", ".erb", ".php", ".swift",
    ".ex", ".exs", ".dart", ".pl", ".pm", ".lua", ".r",
    ".c", ".h", ".cc", ".cpp", ".hpp", ".m", ".mm",
    ".sh", ".bash", ".zsh", ".fish", ".ps1", ".bat", ".cmd",
    # Config and infrastructure, where credentials most often actually live
    ".env", ".cfg", ".ini", ".toml", ".yaml", ".yml", ".json", ".json5",
    ".conf", ".config", ".properties", ".xml", ".plist", ".hcl",
    ".tf", ".tfvars", ".bicep", ".gradle", ".sbt",
    # Key material. Their absence is why a committed private key, one of the
    # most serious findings there is, was invisible to this scanner until now.
    ".pem", ".key", ".p12", ".pfx", ".pkcs12", ".jks", ".ppk", ".asc", ".gpg",
    ".crt", ".cer", ".der", ".p8",
}

# Files worth scanning that have no extension, or an unpredictable one.
_SCAN_FILENAMES = {
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
    ".netrc", "netrc", ".npmrc", ".pypirc", ".htpasswd",
    "credentials", "dockercfg", ".dockercfg", ".dockerconfigjson",
    "dockerfile", "makefile", "procfile", "jenkinsfile",
    ".bashrc", ".zshrc", ".profile", ".bash_profile",
    ".git-credentials", ".s3cfg", ".boto", ".pgpass", ".my.cnf",
}

# Severity ranking, used when a non-live signal caps a finding.
_SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]


def _cap_severity(severity: str, ceiling: str) -> str:
    try:
        return severity if _SEVERITY_ORDER.index(severity) <= _SEVERITY_ORDER.index(ceiling) else ceiling
    except ValueError:
        return ceiling


# Pattern: (name, regex, severity, specificity)
_SECRET_PATTERNS: list[tuple[str, re.Pattern, str, int]] = [
    ("GitHub Personal Access Token", re.compile(r"\bghp_[A-Za-z0-9]{36}\b"), "critical", SPECIFICITY_NAMED_CREDENTIAL),
    ("GitHub OAuth Token", re.compile(r"\bgho_[A-Za-z0-9]{36}\b"), "critical", SPECIFICITY_NAMED_CREDENTIAL),
    ("GitHub App Token", re.compile(r"\bgh[su]_[A-Za-z0-9]{36}\b"), "critical", SPECIFICITY_NAMED_CREDENTIAL),
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "critical", SPECIFICITY_NAMED_CREDENTIAL),
    ("AWS Secret Access Key", re.compile(r"(?i)aws.{0,20}secret.{0,20}['\"]([A-Za-z0-9/+]{40})['\"]"), "critical", SPECIFICITY_NAMED_CREDENTIAL),
    ("OpenAI API Key", re.compile(r"sk-[A-Za-z0-9]{20,}"), "critical", SPECIFICITY_NAMED_CREDENTIAL),
    ("Anthropic API Key", re.compile(r"sk-ant-[A-Za-z0-9\-_]{20,}"), "critical", SPECIFICITY_NAMED_CREDENTIAL),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"), "high", SPECIFICITY_NAMED_CREDENTIAL),
    ("Stripe Secret Key", re.compile(r"sk_(?:live|test)_[0-9a-zA-Z]{24,}"), "critical", SPECIFICITY_NAMED_CREDENTIAL),
    ("Slack Token", re.compile(r"xox[baprs]-[0-9a-zA-Z\-]{10,}"), "high", SPECIFICITY_NAMED_CREDENTIAL),
    # Anchored, or followed by a key body. `_SK_START = b"-----BEGIN OPENSSH
    # PRIVATE KEY-----"` is how every library that *parses* PEM declares the
    # header, and matching it reported the cryptography, rsa and ecdsa packages
    # as leaking keys. Real key material either starts the line, or is embedded
    # with its base64 body on the same line (a JSON or YAML value).
    # Anchored, or followed by a key body. `_SK_START = b"-----BEGIN OPENSSH
    # PRIVATE KEY-----"` is how every library that *parses* PEM declares the
    # header, and matching it bare reported the cryptography, rsa and ecdsa
    # packages as leaking keys. Real key material either begins the line, or
    # carries its base64 body on the same line (a JSON or YAML value).
    ("Private key block", re.compile(
        r"^\s*-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"
        r"|-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----.{0,12}?[A-Za-z0-9+/]{40,}"
    ), "critical", SPECIFICITY_STRUCTURAL),
    ("npm Access Token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"), "critical", SPECIFICITY_NAMED_CREDENTIAL),
    # postgres://user:pass@host, mysql://, mongodb+srv://, redis://, amqp://...
    # No keyword sits next to the password; the URL's own structure is the
    # evidence. The value test below (`_url_password_plausible`) keeps
    # `postgres://user:password@localhost` and `${DB_PASSWORD}` out.
    ("Password in connection URL", re.compile(
        r"\b(?:postgres(?:ql)?|mysql|mariadb|mssql|sqlserver|oracle|mongodb(?:\+srv)?|redis|rediss|amqps?|"
        r"clickhouse|cockroachdb|snowflake)(?:\+\w+)?://[^\s:/@'\"]+:(?P<pw>[^\s:/@'\"]{8,})@[^\s/'\"]+"
    ), "high", SPECIFICITY_STRUCTURAL),
    # Framework signing keys. `SECRET_KEY` (Django, Flask), `SECRET_KEY_BASE`
    # (Rails), `APP_KEY` (Laravel), `JWT_SECRET`: the generic rule below needs
    # the keyword right before the `=`, and `SECRET_KEY` puts `_KEY` there.
    ("Framework secret key", re.compile(
        # Also `app.secret_key = "..."` (Flask's attribute), Rails'
        # `config.secret_key_base = "..."` / `config.secret_token = "..."`, and
        # `app.config['SECRET_KEY_HMAC'] = "..."`. A real key may hold a space
        # (`'F12Zr47j\\3yX R~X@H!jm'`); prose does not pass the value test.
        r"(?:\b(?:SECRET_KEY(?:_BASE|_[A-Z0-9]+)?|APP_KEY|JWT_SECRET(?:_KEY)?|SESSION_SECRET|NEXTAUTH_SECRET)|\.secret_key(?:_base)?|\.secret_token)\b[\"'\]]{0,2}\s*[:=]\s*['\"]([^'\"\s](?:[^'\"\n]{14,}[^'\"\s]))['\"]"
    ), "high", SPECIFICITY_KEYWORD_ASSIGNMENT),
    ("Hardcoded JWT", re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"), "medium", SPECIFICITY_STRUCTURAL),
    ("Generic password in assignment", re.compile(
        # Covers `password = "x"` (most languages), `password := "x"` (Go),
        # `password == "x"` (comparisons), `password: "x"` (YAML/JSON/Ruby),
        # `password => "x"` (Ruby/Puppet) and `password: "x"` (TS object literals).
        r"(?i)(?:password|passwd|pwd|secret|token|api_key|apikey|auth_token|access_key)"
        # An optional closing quote or bracket, so `\"api_key\": \"x\"` (JSON) and
        # `config[:password] => \"x\"` (Ruby) match as readily as `password = \"x\"`.
        r"[\"'\]]?\s*(?::=|=>|[=:]{1,2})\s*['\"]([^'\"]{8,})['\"]"
    ), "high", SPECIFICITY_KEYWORD_ASSIGNMENT),
]

# Config files where values are written without quotes: YAML (Compose,
# Kubernetes, CI), dotenv, Java properties, INI. Only a name that *ends* in a
# credential word counts (`POSTGRES_PASSWORD:` yes, `password_min_length:` no).
_UNQUOTED_CONFIG_SUFFIXES = (".yml", ".yaml", ".properties", ".ini", ".cfg", ".conf")
_UNQUOTED_ASSIGNMENT = re.compile(
    r"(?i)^\s*(?:-\s+)?(?:export\s+)?(?P<name>[\w.\-]*(?:password|passwd|secret|token|api_?key|access_?key|secret_?key|private_?key|auth_?key))"
    r"\s*[:=]\s*(?P<value>[^\s'\"#{}$<>\[\]|&*!][^\s'\"#]*)\s*(?:#.*)?$"
)
# Unquoted values are closer to prose than quoted ones; ask for more.
_UNQUOTED_MIN_ENTROPY = 3.5


def _is_unquoted_config(rel: str) -> bool:
    name = Path(rel).name.lower()
    return name.endswith(_UNQUOTED_CONFIG_SUFFIXES) or name.startswith(".env")


def unquoted_config_value(line: str, rel: str) -> tuple[str, str] | None:
    """(identifier, value) for `POSTGRES_PASSWORD: n8Jz...` in a config file."""
    if not _is_unquoted_config(rel):
        return None
    m = _UNQUOTED_ASSIGNMENT.match(line)
    if not m:
        return None
    value = m.group("value")
    # Translations are unquoted YAML too (`password: 8文字以上`).
    if not value.isascii() or not is_plausible_secret_value(value) or _shannon_entropy(value) < _UNQUOTED_MIN_ENTROPY:
        return None
    return m.group("name"), value


def _url_password_plausible(value: str) -> bool:
    """A real password, not `password`, `postgres` or `${DB_PASSWORD}`."""
    return (
        "$" not in value and "{" not in value and "%" not in value
        and not _looks_like_prose(value)
    )


# ── Non-live signals ───────────────────────────────────────────────────────

# Credential values published in vendor documentation. These appear in millions
# of repositories and grant nothing; treating them as live is the fastest way
# to lose a user's trust in the whole report.
_DOCUMENTED_EXAMPLES = {
    "AKIAIOSFODNN7EXAMPLE",
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    "AKIAI44QH8DHBEXAMPLE",
}

# Substrings that a real credential does not contain, because they are the
# words humans write when they mean "put your own value here".
_PLACEHOLDER_TOKENS = (
    "example", "replace", "changeme", "change_me", "change-me", "your_", "your-", "yourkey",
    "not-used", "not_used", "notused", "do-not-use", "not-for-prod",
    "yourtoken", "placeholder", "dummy", "fake", "sample", "insert", "todo",
    "xxxx", "notreal", "not_real", "redacted", "<", ">", "...",
)

# Path segments whose contents are, by convention, not production configuration.
# Conventions differ by language, so this covers several: `testdata/` is Go's,
# `__tests__/` is JavaScript's, `spec/` is Ruby's, `src/test/` is Java's.
_NON_PRODUCTION_SEGMENTS = {
    "test", "tests", "testing", "__tests__", "spec", "specs", "testdata",
    "fixture", "fixtures", "factories", "mock", "mocks", "stub", "stubs",
    "doc", "docs", "documentation", "example", "examples", "sample", "samples",
    "demo", "demos", "migrations", "benchmark", "benchmarks", "bench",
    "e2e", "integration-tests", "cypress", "playwright", "storybook",
}

# Identifier names that announce the value is not real.
_PLACEHOLDER_IDENTIFIER = re.compile(
    r"(?i)\b(fake|dummy|example|sample|placeholder|mock|stub|test|invalid|expired|revoked)\w*"
)

_IDENTIFIER_BEFORE_MATCH = re.compile(r"""(?i)([A-Za-z_][\w\-\.]*)\s*["']?\s*[=:]\s*["']?\s*$""")

# Test-file naming, across languages. Each ecosystem picked its own convention,
# and a scanner that only knows Python's treats `config_test.go` as production
# code. Covers test_x.py, conftest.py, x_test.go, x.test.ts, x.spec.js,
# x_spec.rb, UserTest.java, BillingTests.cs.
#
# Separators are required on purpose. An earlier version matched a bare
# `test\.[a-z]+$`, which made `latest.go` and `contest.py` look like test files
# and would have quietly downgraded a real credential in either.
_TEST_FILENAME = re.compile(
    r"(?i:^test_)"                 # test_billing.py
    r"|(?i:^conftest)"             # conftest.py
    r"|(?i:^tests?\.[a-z]+$)"      # test.go
    r"|[._-](?i:test)\."           # config_test.go, billing.test.ts
    r"|[._-](?i:spec)\."           # user_spec.rb, billing.spec.js
    r"|[a-z]Tests?\.[A-Za-z]+$"    # UserTest.java, BillingTests.cs
)

# Files that exist to be copied and filled in, never to hold a live value.
_TEMPLATE_FILENAME = re.compile(
    r"(?i)(\.example|\.sample|\.template|\.dist|\.default|\.tmpl)"
)


def _is_sequence(value: str) -> bool:
    """`abcdefghijklmnopqrstuvwxyz0123456789`: typed to fill a slot, not generated."""
    if len(value) < 16:
        return False
    steps = sum(1 for a, b in zip(value, value[1:], strict=False) if ord(b) - ord(a) == 1)
    return steps / (len(value) - 1) >= 0.8


def _low_character_diversity(value: str) -> bool:
    """A run of one or two repeated characters is padding, not entropy."""
    body = re.sub(r"^(ghp_|gho_|ghs_|ghu_|sk-ant-|sk-|sk_live_|sk_test_|AKIA|AIza|xox[baprs]-)", "", value)
    return len(body) >= 8 and len(set(body.lower())) <= 2


def _non_live_signals(value: str, identifier: str, rel_path: str) -> list[str]:
    """
    Independent reasons to believe `value` is not a live credential.

    Each entry is phrased so it can be shown to a user as justification. The
    caller decides what to do with the count; this function only observes.
    """
    signals: list[str] = []
    lowered = value.lower()

    if value in _DOCUMENTED_EXAMPLES:
        signals.append("the value is a credential published in vendor documentation")
    elif value.startswith("sk_test_"):
        # Stripe's own namespace split: test-mode keys address test-mode data
        # and cannot move money. Distinct from a placeholder — this one is a
        # real key, for a sandbox.
        signals.append("sk_test_ is Stripe's test-mode prefix, which cannot access live data")
    elif _low_character_diversity(value):
        signals.append("the value is padding (a single repeated character)")
    elif any(tok in lowered for tok in _PLACEHOLDER_TOKENS):
        signals.append("the value contains placeholder text")

    segments = {seg.lower() for seg in Path(rel_path).parts[:-1]}
    # Matched with its original case: Java and C# mark tests by capitalisation
    # (`BillingTest.java`), which a lowercased name cannot express. The parts of
    # the pattern that should ignore case say so themselves.
    filename = Path(rel_path).name
    if segments & _NON_PRODUCTION_SEGMENTS:
        signals.append(f"the path is a non-production directory ({rel_path})")
    elif _TEST_FILENAME.search(filename) or _TEMPLATE_FILENAME.search(filename.lower()):
        signals.append(f"the file name marks it as a template or test ({filename})")

    if identifier and _PLACEHOLDER_IDENTIFIER.search(identifier):
        signals.append(f"the identifier is named {identifier}")

    return signals


# ── Entropy ────────────────────────────────────────────────────────────────

_ENTROPY_THRESHOLD = 4.5
_MIN_ENTROPY_LEN = 20


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {c: s.count(c) / len(s) for c in set(s)}
    return -sum(p * math.log2(p) for p in freq.values())


# A CamelCase word: one capital followed by at least three lower-case letters.
_CAMEL_WORD = re.compile(r"[A-Z][a-z]{3,}")

# Share of a string that has to be made of CamelCase words before it is read as
# an identifier rather than a key. Chosen by measurement, not taste: against
# 20,000 random strings per length over the base64 alphabet, this threshold
# suppresses 0.23% of 24-character keys, 0.03% of 40-character keys and none at
# 64 characters, while the identifiers that caused real false positives score
# 0.72-0.92. Counting words instead of measuring their share looked equivalent
# on examples and was not: it discarded 6% of random 40-character keys and 23%
# of 64-character ones, because a long random string accumulates word-shaped
# runs by chance.
_PROSE_COVERAGE = 0.60


def _camel_coverage(value: str) -> float:
    return sum(len(m) for m in _CAMEL_WORD.findall(value)) / max(len(value), 1)


def _looks_like_prose(value: str) -> bool:
    """
    True for high-entropy strings that are structurally not credentials.

    Shannon entropy cannot tell a random key from a long CamelCase identifier
    or the alphabet — both score near the maximum because their characters are
    distinct. Two structural checks separate them:

    - Every credential format in use (AWS, GitHub, Stripe, Slack, Google, and
      base64-encoded key material) mixes letters with digits.
    - Identifiers are mostly made of words; keys are not.

    This only gates the entropy detector, which is the safety net for formats
    we have no pattern for. The named-credential patterns above are unaffected.
    """
    if not (any(c.isdigit() for c in value) and any(c.isalpha() for c in value)):
        return True
    return _camel_coverage(value) >= _PROSE_COVERAGE


# Values that are shaped like code, not like credentials.
_CONSTANT_NAME = re.compile(r"^[A-Z][A-Z0-9_]{3,}$")          # REVISION_SCRIPT_FILENAME
_DOTTED_PATH = re.compile(r"^[\w.]+\.[A-Za-z]{2,}$")           # app.module.Class, file.json
_URL_OR_PATH = re.compile(r"(^\w+://)|(^/)|(^\./)|(^[a-z]+/[a-z]+$)")  # URLs, paths, MIME types


def is_plausible_secret_value(value: str) -> bool:
    """
    Whether a string next to a password-ish name could be a credential at all.

    The generic `token = "..."` rule is by far the noisiest thing this scanner
    does, because the keyword can be the tail of an unrelated identifier
    (`REVISION_SCRIPT_TOKEN`) and the value can be anything. Measured against
    every package installed in this project, that one rule produced 6,561 of
    6,910 findings -- 95% of the output, essentially all of it wrong.

    The fix judges the *value* rather than the name, because a name like
    `STRIPE_SECRET_KEY` is exactly what a real credential is called and cannot
    be used to discriminate. A credential is not a constant name, not a dotted
    import path, not a URL, not a sentence, and is not made only of letters.
    """
    if len(value) < 12 or " " in value:
        return False
    if _CONSTANT_NAME.match(value) or _DOTTED_PATH.match(value) or _URL_OR_PATH.match(value):
        return False
    # Word-shaped strings and letters-only strings are the same two structural
    # gates the entropy detector uses, and for the same reason.
    return not _looks_like_prose(value)


def _check_entropy(line: str) -> list[tuple[str, str]]:
    """Find high-entropy string literals that might be secrets."""
    findings = []
    pattern = r"['\"]([A-Za-z0-9+/=_\-]{" + str(_MIN_ENTROPY_LEN) + r",})['\"]"
    for match in re.finditer(pattern, line):
        value = match.group(1)
        if _looks_like_prose(value):
            continue
        if _shannon_entropy(value) >= _ENTROPY_THRESHOLD:
            findings.append(("High-entropy string (possible secret)", value))
    return findings


# Evidence is stored, rendered in the UI and printed in the PDF, so it has to
# stay a readable fragment. A minified bundle or a lockfile is one line that can
# run to megabytes; without a cap, a single finding would carry all of it.
_EVIDENCE_WINDOW = 300


def _mask(line: str, secret: str) -> str:
    """Replace a secret value with a recognisable but useless prefix."""
    stripped = line.strip()
    if not secret:
        return stripped[:_EVIDENCE_WINDOW]

    keep = secret[:4] if len(secret) > 8 else ""
    masked = stripped.replace(secret, f"{keep}****REDACTED****")
    if len(masked) <= _EVIDENCE_WINDOW:
        return masked

    # Keep the redaction in view rather than the first 300 characters of a
    # minified line, which would show nothing relevant.
    marker = masked.find("****REDACTED****")
    start = max(0, marker - _EVIDENCE_WINDOW // 2)
    end = min(len(masked), start + _EVIDENCE_WINDOW)
    return ("…" if start else "") + masked[start:end] + ("…" if end < len(masked) else "")


# Files whose content is generated by a tool rather than written by a person.
# They are full of base64 that is deliberately high-entropy -- npm integrity
# hashes, Go module sums, source maps -- and none of it is a credential.
#
# They are still scanned, just not by the entropy detector: a lockfile can
# legitimately contain a private registry URL with a token embedded in it, and
# the named patterns catch that. Dropping these files entirely would trade one
# false positive for a real miss.
_GENERATED_FILENAMES = {
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
    "go.sum", "gemfile.lock", "cargo.lock", "composer.lock", "poetry.lock",
    "uv.lock", "pdm.lock", "pipfile.lock", "packages.lock.json",
}
_GENERATED_SUFFIXES = (".min.js", ".min.css", ".map", ".lock", ".snap")


def _is_generated(path: Path) -> bool:
    name = path.name.lower()
    return name in _GENERATED_FILENAMES or name.endswith(_GENERATED_SUFFIXES)


def value_digest(value: str) -> str:
    """Stable, non-reversible identity for a credential value."""
    return hashlib.sha256(value.encode("utf-8", errors="ignore")).hexdigest()[:24]


def live_digests(findings: list[RawFinding]) -> set[str]:
    """Digests of every credential value the findings stand for, folded ones included."""
    out: set[str] = set()
    for f in findings:
        if "value_digest" in f.extra:
            out.add(f.extra["value_digest"])
        out.update(f.extra.get("value_digests", ()))
    return out


def _non_production_path(rel: str) -> bool:
    segments = {seg.lower() for seg in Path(rel).parts[:-1]}
    name = Path(rel).name
    return bool(
        segments & _NON_PRODUCTION_SEGMENTS
        or _TEST_FILENAME.search(name)
        or _TEMPLATE_FILENAME.search(name.lower())
    )


_FOLD_EVIDENCE_LINES = 6


def _fold_non_production(findings: list[RawFinding], rel: str) -> list[RawFinding]:
    """
    One finding per test, fixture, docs or template file, not one per value.

    A scanner's or an auth library's own test suite holds credential-shaped
    fixtures on purpose, often dozens. Each is already lowered to low because
    of where it lives; listing them one by one buried the real findings in the
    report without telling the reader anything the file name does not. They
    are still reported -- a real key pasted into a test is still a leak -- as
    one finding that names every line.
    """
    if len(findings) < 2 or not _non_production_path(rel):
        return findings
    if any(f.severity != "low" for f in findings):
        return findings
    # One value can match a named pattern and the entropy check; the most
    # specific match speaks for its line.
    per_line: dict[int, RawFinding] = {}
    for f in findings:
        held = per_line.get(f.line_start or 0)
        if held is None or f.specificity > held.specificity:
            per_line[f.line_start or 0] = f
    if len(per_line) < 2:
        return findings
    digests = sorted({d for d in live_digests(findings)})
    findings = [per_line[n] for n in sorted(per_line)]
    kinds = sorted({f.title.removesuffix(" detected") for f in findings})
    lines = [f.line_start for f in findings if f.line_start]
    evidence = "\n".join(
        f"{f.line_start}: {f.evidence}" for f in findings[:_FOLD_EVIDENCE_LINES]
    )
    if len(findings) > _FOLD_EVIDENCE_LINES:
        evidence += f"\n... and {len(findings) - _FOLD_EVIDENCE_LINES} more"
    first = findings[0]
    return [RawFinding(
        scanner=first.scanner,
        severity="low",
        category="secrets",
        title="Credential-shaped values in a test or example file",
        description=(
            f"{len(findings)} values in {rel} have the shape of credentials "
            f"({', '.join(kinds)}), on lines {', '.join(str(n) for n in lines)}. "
            "The file is in a non-production location (test, fixture, docs or "
            "template code), so they are most likely fixtures; they are grouped "
            "into one finding and kept at low. "
            "Check that none of them is a real key someone pasted in."
        ),
        file_path=rel,
        line_start=first.line_start,
        line_end=findings[-1].line_start,
        evidence=evidence,
        remediation=(
            "If every value is made up, nothing to do; dismiss this finding or list "
            "the file in .vemirixignore. If any is real, rotate it and load it from "
            "the environment in the test instead."
        ),
        specificity=max(f.specificity for f in findings),
        extra={
            "confidence": "low",
            "value_digests": digests,
        },
    )]


def should_scan_path(path: Path) -> bool:
    """True for file types where credentials are looked for."""
    name = path.name
    return (
        path.suffix.lower() in _SCAN_EXTENSIONS
        or name in _SCAN_FILENAMES
        or name.lower().startswith(".env")
    )


class SecretsScanner(ScannerBase):
    name = "secrets"

    def scan(self) -> list[RawFinding]:
        findings: list[RawFinding] = []

        for path in self.repo_path.rglob("*"):
            if not path.is_file() or not should_scan_path(path):
                continue
            if self._is_ignored(path):
                continue

            rel = self._relative(path)
            try:
                lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
            except (OSError, PermissionError):
                continue

            use_entropy = not _is_generated(path)
            in_file: list[RawFinding] = []
            for lineno, line in enumerate(lines, start=1):
                in_file.extend(self.scan_line(line, lineno, rel, use_entropy=use_entropy))
            findings.extend(_fold_non_production(in_file, rel))

        return findings

    def scan_line(
        self, line: str, lineno: int, rel: str, *, use_entropy: bool = True
    ) -> list[RawFinding]:
        out: list[RawFinding] = []

        for name, pattern, severity, specificity in _SECRET_PATTERNS:
            match = pattern.search(line)
            if not match:
                continue

            # The value is the last capturing group when there is one (the
            # patterns capture the credential itself), else the whole match.
            value = match.group(match.lastindex) if match.lastindex else match.group(0)
            identifier = self._identifier_for(line, match.start())

            # The keyword rule matches on a name, which real credentials and
            # ordinary constants share. Everything else here matches a vendor's
            # documented format, which nothing else looks like.
            judged = value
            if name == "Framework secret key" and re.search(r"<%|\{\{|\$\{|\w\(", value):
                continue  # `'<%= SecureRandom.hex(64) %>'`: code that makes a key, not a key
            if name == "Framework secret key" and 0 < value.count(" ") <= 2:
                # Hand-typed signing keys hold the odd space; a sentence holds many.
                judged = value.replace(" ", "")
            if specificity == SPECIFICITY_KEYWORD_ASSIGNMENT and not is_plausible_secret_value(judged):
                continue
            if name == "Password in connection URL" and not _url_password_plausible(value):
                continue

            finding = self._build(
                title=f"{name} detected",
                description=(
                    f"A {name} appears to be hardcoded in the source code. "
                    "Hardcoded credentials are a critical security risk — "
                    "anyone with access to the repository can read and use them."
                ),
                severity=severity,
                specificity=specificity,
                value=value,
                identifier=identifier,
                line=line,
                lineno=lineno,
                rel=rel,
                remediation=(
                    "Remove the hardcoded credential immediately. "
                    "Rotate the affected key/token. "
                    "Use environment variables or a secrets manager "
                    "(e.g. AWS Secrets Manager, HashiCorp Vault)."
                ),
                base_confidence="high",
            )
            if finding:
                out.append(finding)

        unquoted = unquoted_config_value(line, rel) if not out else None
        if unquoted:
            identifier, value = unquoted
            finding = self._build(
                title="Credential in configuration file detected",
                description=(
                    f"`{identifier}` is set to a literal value in a configuration file. "
                    "Anyone with access to the repository can read and use it."
                ),
                severity="high",
                specificity=SPECIFICITY_KEYWORD_ASSIGNMENT,
                value=value,
                identifier=identifier,
                line=line,
                lineno=lineno,
                rel=rel,
                remediation=(
                    "Remove the value and rotate it. Read it from the environment "
                    "(`${VAR}` in Compose) or a secrets manager instead."
                ),
                base_confidence="medium",
            )
            if finding:
                out.append(finding)

        for label, value in (_check_entropy(line) if use_entropy else []):
            identifier = self._identifier_for(line, line.find(value))
            finding = self._build(
                title=label,
                description=(
                    "A high-entropy string literal was found that may be a secret or credential. "
                    "Review this value to confirm whether it is sensitive."
                ),
                severity="medium",
                specificity=SPECIFICITY_ENTROPY,
                value=value,
                identifier=identifier,
                line=line,
                lineno=lineno,
                rel=rel,
                remediation="If this is a secret, move it to environment variables or a secrets manager.",
                base_confidence="medium",
            )
            if finding:
                out.append(finding)

        return out

    @staticmethod
    def _identifier_for(line: str, match_start: int) -> str:
        """The variable or key name immediately to the left of the match, if any."""
        prefix = line[:match_start]
        found = _IDENTIFIER_BEFORE_MATCH.search(prefix)
        return found.group(1) if found else ""

    def _build(
        self,
        *,
        title: str,
        description: str,
        severity: str,
        specificity: int,
        value: str,
        identifier: str,
        line: str,
        lineno: int,
        rel: str,
        remediation: str,
        base_confidence: str,
    ) -> RawFinding | None:
        """Apply the non-live policy, then construct the finding (or suppress it)."""
        # An exact match against a credential published in vendor
        # documentation is proof, not a signal: the value is public, grants
        # nothing, and appears in thousands of tutorials. It is suppressed on
        # its own, unlike the weaker signals below which need corroboration.
        if value in _DOCUMENTED_EXAMPLES or _is_sequence(value):
            return None

        signals = _non_live_signals(value, identifier, rel)
        confidence = base_confidence

        if len(signals) >= 2:
            # Two independent reasons. Staying quiet is the right call: this is
            # the case that decides whether a user keeps the tool switched on.
            return None
        if len(signals) == 1:
            severity = _cap_severity(severity, "low")
            confidence = "low"
            description = (
                f"{description}\n\nSeverity was lowered because {signals[0]}. "
                "Verify it before dismissing — a single signal is not proof."
            )

        return RawFinding(
            scanner=self.name,
            severity=severity,
            category="secrets",
            title=title,
            description=description,
            file_path=rel,
            line_start=lineno,
            evidence=_mask(line, value),
            remediation=remediation,
            specificity=specificity,
            # A digest, never the value: lets the history scanner tell whether
            # a credential it found in an old commit is still in the tree,
            # without carrying the credential itself any further.
            extra={"confidence": confidence, "value_digest": value_digest(value)},
        )
