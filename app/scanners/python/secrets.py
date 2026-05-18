"""
Python repo secrets scanner.

Purpose:
- Detects leaked credentials (API keys, tokens, passwords) in code/config files.
- Outputs raw findings with file/line + evidence for normalization.
"""
from __future__ import annotations

import math
import re
from pathlib import Path

from app.scanners.base import RawFinding, ScannerBase

# File extensions to scan
_SCAN_EXTENSIONS = {
    ".py", ".env", ".cfg", ".ini", ".toml", ".yaml", ".yml",
    ".json", ".sh", ".bash", ".zsh", ".conf", ".config",
}

# Directories to skip entirely
_SKIP_DIRS = {
    ".git", "__pycache__", "node_modules", ".venv", "venv", ".tox",
    "dist", "build", ".eggs", "htmlcov",
}

# Pattern: (name, regex, severity)
_SECRET_PATTERNS: list[tuple[str, re.Pattern, str]] = [
    ("GitHub Personal Access Token", re.compile(r"ghp_[A-Za-z0-9]{36}"), "critical"),
    ("GitHub OAuth Token", re.compile(r"gho_[A-Za-z0-9]{36}"), "critical"),
    ("GitHub App Token", re.compile(r"(ghs_|ghu_)[A-Za-z0-9]{36}"), "critical"),
    ("AWS Access Key ID", re.compile(r"AKIA[0-9A-Z]{16}"), "critical"),
    ("AWS Secret Access Key", re.compile(r"(?i)aws.{0,20}secret.{0,20}['\"]([A-Za-z0-9/+]{40})['\"]"), "critical"),
    ("OpenAI API Key", re.compile(r"sk-[A-Za-z0-9]{20,}"), "critical"),
    ("Anthropic API Key", re.compile(r"sk-ant-[A-Za-z0-9\-_]{20,}"), "critical"),
    ("Google API Key", re.compile(r"AIza[0-9A-Za-z\-_]{35}"), "high"),
    ("Stripe Secret Key", re.compile(r"sk_(live|test)_[0-9a-zA-Z]{24,}"), "critical"),
    ("Slack Token", re.compile(r"xox[baprs]-[0-9a-zA-Z\-]{10,}"), "high"),
    ("Generic password in assignment", re.compile(
        r"(?i)(password|passwd|pwd|secret|token|api_key)\s*[=:]\s*['\"]([^'\"]{8,})['\"]"
    ), "high"),
    ("Hardcoded JWT", re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"), "medium"),
    ("Private key block", re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"), "critical"),
]

# Minimum Shannon entropy threshold for high-entropy strings
_ENTROPY_THRESHOLD = 4.5
_MIN_ENTROPY_LEN = 20


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {c: s.count(c) / len(s) for c in set(s)}
    return -sum(p * math.log2(p) for p in freq.values())


def _check_entropy(line: str) -> list[tuple[str, str]]:
    """Find high-entropy string literals that might be secrets."""
    findings = []
    for match in re.finditer(r"['\"]([A-Za-z0-9+/=_\-]{%d,})['\"]" % _MIN_ENTROPY_LEN, line):
        value = match.group(1)
        if _shannon_entropy(value) >= _ENTROPY_THRESHOLD:
            findings.append(("High-entropy string (possible secret)", value))
    return findings


class SecretsScanner(ScannerBase):
    name = "secrets"

    def scan(self) -> list[RawFinding]:
        findings: list[RawFinding] = []

        for path in self.repo_path.rglob("*"):
            if not path.is_file():
                continue
            # Skip unwanted directories
            if any(part in _SKIP_DIRS for part in path.parts):
                continue
            if path.suffix.lower() not in _SCAN_EXTENSIONS:
                continue

            try:
                lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
            except (OSError, PermissionError):
                continue

            for lineno, line in enumerate(lines, start=1):
                # Pattern-based detection
                for name, pattern, severity in _SECRET_PATTERNS:
                    if pattern.search(line):
                        # Mask the matched value in evidence
                        masked = pattern.sub(
                            lambda m: m.group(0)[:4] + "****REDACTED****", line.strip()
                        )
                        findings.append(RawFinding(
                            scanner=self.name,
                            raw_severity=severity,
                            category="secrets",
                            title=f"{name} detected",
                            description=(
                                f"A {name} appears to be hardcoded in the source code. "
                                "Hardcoded credentials are a critical security risk — "
                                "anyone with access to the repository can read and use them."
                            ),
                            file_path=self._relative(path),
                            line_start=lineno,
                            evidence=masked,
                            remediation=(
                                "Remove the hardcoded credential immediately. "
                                "Rotate the affected key/token. "
                                "Use environment variables or a secrets manager (e.g. AWS Secrets Manager, HashiCorp Vault)."
                            ),
                            extra={"confidence": "high"},
                        ))

                # Entropy-based detection
                for label, value in _check_entropy(line):
                    masked = line.strip().replace(value, value[:4] + "****REDACTED****")
                    findings.append(RawFinding(
                        scanner=self.name,
                        raw_severity="medium",
                        category="secrets",
                        title=label,
                        description=(
                            "A high-entropy string literal was found that may be a secret or credential. "
                            "Review this value to confirm whether it is sensitive."
                        ),
                        file_path=self._relative(path),
                        line_start=lineno,
                        evidence=masked,
                        remediation="If this is a secret, move it to environment variables or a secrets manager.",
                        extra={"confidence": "medium"},
                    ))

        return findings
