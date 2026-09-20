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
    ".py", ".env", ".cfg", ".ini", ".toml", ".yaml", ".yml",
    ".json", ".sh", ".bash", ".zsh", ".conf", ".config",
    # Key material. Their absence is why a committed private key — one of the
    # most serious findings there is — was invisible to this scanner until now.
    ".pem", ".key", ".p12", ".pfx", ".pkcs12", ".jks", ".ppk", ".asc", ".gpg",
}

# Files worth scanning that have no extension, or an unpredictable one.
_SCAN_FILENAMES = {
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
    ".netrc", "netrc", ".npmrc", ".pypirc", ".htpasswd",
    "credentials", "dockercfg", ".dockercfg",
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
    ("GitHub Personal Access Token", re.compile(r"ghp_[A-Za-z0-9]{36}"), "critical", SPECIFICITY_NAMED_CREDENTIAL),
    ("GitHub OAuth Token", re.compile(r"gho_[A-Za-z0-9]{36}"), "critical", SPECIFICITY_NAMED_CREDENTIAL),
    ("GitHub App Token", re.compile(r"(ghs_|ghu_)[A-Za-z0-9]{36}"), "critical", SPECIFICITY_NAMED_CREDENTIAL),
    ("AWS Access Key ID", re.compile(r"AKIA[0-9A-Z]{16}"), "critical", SPECIFICITY_NAMED_CREDENTIAL),
    ("AWS Secret Access Key", re.compile(r"(?i)aws.{0,20}secret.{0,20}['\"]([A-Za-z0-9/+]{40})['\"]"), "critical", SPECIFICITY_NAMED_CREDENTIAL),
    ("OpenAI API Key", re.compile(r"sk-[A-Za-z0-9]{20,}"), "critical", SPECIFICITY_NAMED_CREDENTIAL),
    ("Anthropic API Key", re.compile(r"sk-ant-[A-Za-z0-9\-_]{20,}"), "critical", SPECIFICITY_NAMED_CREDENTIAL),
    ("Google API Key", re.compile(r"AIza[0-9A-Za-z\-_]{35}"), "high", SPECIFICITY_NAMED_CREDENTIAL),
    ("Stripe Secret Key", re.compile(r"sk_(live|test)_[0-9a-zA-Z]{24,}"), "critical", SPECIFICITY_NAMED_CREDENTIAL),
    ("Slack Token", re.compile(r"xox[baprs]-[0-9a-zA-Z\-]{10,}"), "high", SPECIFICITY_NAMED_CREDENTIAL),
    ("Private key block", re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"), "critical", SPECIFICITY_STRUCTURAL),
    ("Hardcoded JWT", re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"), "medium", SPECIFICITY_STRUCTURAL),
    ("Generic password in assignment", re.compile(
        r"(?i)(?:password|passwd|pwd|secret|token|api_key)\s*[=:]{1,2}\s*['\"]([^'\"]{8,})['\"]"
    ), "high", SPECIFICITY_KEYWORD_ASSIGNMENT),
]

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
    "example", "replace", "changeme", "change_me", "your_", "your-", "yourkey",
    "yourtoken", "placeholder", "dummy", "fake", "sample", "insert", "todo",
    "xxxx", "notreal", "not_real", "redacted", "<", ">", "...",
)

# Path segments whose contents are, by convention, not production configuration.
_NON_PRODUCTION_SEGMENTS = {
    "test", "tests", "testing", "__tests__", "spec", "specs",
    "fixture", "fixtures", "factories", "mock", "mocks", "stub", "stubs",
    "doc", "docs", "documentation", "example", "examples", "sample", "samples",
    "demo", "demos", "migrations", "benchmark", "benchmarks", "bench",
}

# Identifier names that announce the value is not real.
_PLACEHOLDER_IDENTIFIER = re.compile(
    r"(?i)\b(fake|dummy|example|sample|placeholder|mock|stub|test|invalid|expired|revoked)\w*"
)

_IDENTIFIER_BEFORE_MATCH = re.compile(r"""(?i)([A-Za-z_][\w\-\.]*)\s*["']?\s*[=:]\s*["']?\s*$""")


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
    filename = Path(rel_path).name.lower()
    if segments & _NON_PRODUCTION_SEGMENTS:
        signals.append(f"the path is a non-production directory ({rel_path})")
    elif (
        filename.startswith("test_")
        or filename.startswith("conftest")
        or ".example" in filename
        or ".sample" in filename
        or ".template" in filename
        or filename.endswith(("_test.py", ".example", ".sample", ".template", ".dist"))
    ):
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


def _mask(line: str, secret: str) -> str:
    """Replace a secret value with a recognisable but useless prefix."""
    if not secret:
        return line.strip()
    keep = secret[:4] if len(secret) > 8 else ""
    return line.strip().replace(secret, f"{keep}****REDACTED****")


class SecretsScanner(ScannerBase):
    name = "secrets"

    def _should_scan(self, path: Path) -> bool:
        name = path.name
        return (
            path.suffix.lower() in _SCAN_EXTENSIONS
            or name in _SCAN_FILENAMES
            or name.lower().startswith(".env")
        )

    def scan(self) -> list[RawFinding]:
        findings: list[RawFinding] = []

        for path in self.repo_path.rglob("*"):
            if not path.is_file() or not self._should_scan(path):
                continue
            if self._is_ignored(path):
                continue

            rel = self._relative(path)
            try:
                lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
            except (OSError, PermissionError):
                continue

            for lineno, line in enumerate(lines, start=1):
                findings.extend(self._scan_line(line, lineno, rel))

        return findings

    def _scan_line(self, line: str, lineno: int, rel: str) -> list[RawFinding]:
        out: list[RawFinding] = []

        for name, pattern, severity, specificity in _SECRET_PATTERNS:
            match = pattern.search(line)
            if not match:
                continue

            # The value is the last capturing group when there is one (the
            # patterns capture the credential itself), else the whole match.
            value = match.group(match.lastindex) if match.lastindex else match.group(0)
            identifier = self._identifier_for(line, match.start())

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

        for label, value in _check_entropy(line):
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
        if value in _DOCUMENTED_EXAMPLES:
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
            extra={"confidence": confidence},
        )
