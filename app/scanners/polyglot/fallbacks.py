"""
Secrets that quietly fall back to a value written in the code.

    const secret = process.env.JWT_SECRET || 'dev_secret_change_me';

Nothing here is a leaked credential -- the value is a placeholder, and the
secrets scanner is right to stay quiet about it. The bug is the fallback: when
the variable is missing in production, the service starts anyway and signs
every session with a string anyone can read on GitHub. Whoever has it can mint
a token for any user. Botsmith's owner found this one by hand after Vemirix
missed it.

One rule per language, for the forms that read an environment variable or a
config key and supply a literal default. Names must look like a secret
(SECRET, KEY, TOKEN, PASSWORD) and not like an identifier or a location
(`_ID`, `_URL`, `_PATH`, `PUBLIC`). An empty default is left alone: it is how
optional integrations are switched off, and it fails closed for signing.

A file that refuses to start without the variable (`if (!process.env.X) throw`,
`raise ... if not os.environ.get`) is taken as already handled.
"""
from __future__ import annotations

import re
from pathlib import Path

from app.scanners.base import RawFinding
from app.scanners.polyglot.scanner import PolyglotSASTScanner, language_of

_NAME = r"(?!\w*(?:PUBLIC|_IDS?\b|_URL|_URI|_PATH|_FILE|_NAME|_HOST|_PORT|_ALG|_ISSUER|_AUDIENCE|_EXPIR|_TTL))\w*(?:SECRET|KEY|TOKEN|PASSWORD|PASSWD|PASSPHRASE|SALT)\w*"
_NAME_CI = r"(?i:[\w.:\-]*(?:secret|key|token|password|passphrase|salt)[\w.\-]*)"
_VALUE = r"""(?:"[^"\s]{2,}"|'[^'\s]{2,}'|`[^`\s$]{2,}`)"""

_PATTERNS: dict[str, re.Pattern[str]] = {
    "javascript": re.compile(
        rf"""\bprocess\.env(?:\.(?P<n1>{_NAME})|\[\s*["'](?P<n2>{_NAME})["']\s*\])\s*(?:\|\||\?\?)\s*{_VALUE}"""
    ),
    "python": re.compile(
        rf"""\bos\.(?:environ\.get|getenv)\(\s*["'](?P<n1>{_NAME})["']\s*,\s*{_VALUE}"""
        rf"""|\bos\.environ\.get\(\s*["'](?P<n2>{_NAME})["']\s*\)\s+or\s+{_VALUE}"""
    ),
    "ruby": re.compile(
        rf"""\bENV\.fetch\(\s*["'](?P<n1>{_NAME})["']\s*,\s*{_VALUE}"""
        rf"""|\bENV\[\s*["'](?P<n2>{_NAME})["']\s*\]\s*\|\|\s*{_VALUE}"""
    ),
    "php": re.compile(
        rf"""\benv\(\s*["'](?P<n1>{_NAME})["']\s*,\s*{_VALUE}"""
        rf"""|\bgetenv\(\s*["'](?P<n2>{_NAME})["']\s*\)\s*\?:\s*{_VALUE}"""
    ),
    "java": re.compile(
        rf"""@Value\(\s*"\$\{{(?P<n1>{_NAME_CI}):[^}}"]{{2,}}\}}"""
    ),
    "csharp": re.compile(
        rf"""\bEnvironment\.GetEnvironmentVariable\(\s*"(?P<n1>{_NAME})"\s*\)\s*\?\?\s*{_VALUE}"""
        rf"""|\[\s*"(?P<n2>{_NAME_CI})"\s*\]\s*\?\?\s*{_VALUE}"""
    ),
}

# The file already refuses to run without the variable.
_GUARD = re.compile(
    r"if\s*\(\s*!\s*process\.env\.\w*(?:SECRET|KEY|TOKEN|PASSWORD)\w*\s*\)\s*(?:\{\s*)?throw"
    r"|throw\s+new\s+Error\([^)]*(?:SECRET|KEY|TOKEN|PASSWORD)"
    r"|raise\s+\w+\([^)]*(?:SECRET|KEY|TOKEN|PASSWORD)"
    r"|abort\([^)]*(?:SECRET|KEY|TOKEN|PASSWORD)",
)

_EXTENSIONS = {".py": "python"}


class SecretFallbackScanner(PolyglotSASTScanner):
    """Environment secrets with a hard-coded default, in every language Vemirix analyses."""

    name = "sast"

    def scan(self) -> list[RawFinding]:
        findings: list[RawFinding] = []
        for path in sorted(self.repo_path.rglob("*")):
            language = _language(path)
            if not language or not path.is_file() or self._is_ignored(path):
                continue
            rel = self._relative(path)
            if self._skip(path, rel):
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            findings.extend(self.scan_source(text, language, rel))
        return findings

    def scan_source(self, text: str, language: str, rel: str) -> list[RawFinding]:
        pattern = _PATTERNS.get(language)
        if not pattern or _GUARD.search(text):
            return []
        out: list[RawFinding] = []
        for lineno, line in enumerate(text.splitlines(), start=1):
            if len(line) > 2_000 or line.lstrip().startswith(("//", "#", "*", "/*")):
                continue
            m = pattern.search(line)
            if not m:
                continue
            var = next(v for k, v in m.groupdict().items() if k.startswith("n") and v)
            out.append(RawFinding(
                scanner=self.name,
                severity="medium",
                category="configuration",
                title="Secret falls back to a value written in the code (VX-SECRET-FALLBACK)",
                description=(
                    f"If `{var}` is not set, the service starts anyway and uses the default "
                    "written on this line. For a signing key that means anyone who can read "
                    "the code can forge sessions or tokens; for a password, it is the "
                    "password. A missing secret should stop the service, not be papered over."
                ),
                file_path=rel,
                line_start=lineno,
                evidence=line.strip()[:300],
                remediation=(
                    f"CWE-1188. Read `{var}` without a default and refuse to start when it is "
                    "missing, at least outside local development (for example, throw at startup "
                    "when NODE_ENV is production). Keep development defaults in an untracked "
                    ".env file instead of the code."
                ),
                extra={"confidence": "high", "test_id": "VX-SECRET-FALLBACK", "variable": var},
            ))
        return out


def _language(path: Path) -> str | None:
    return _EXTENSIONS.get(path.suffix.lower()) or language_of(path)
