"""
Common AI task utilities.

Purpose:
- Shared system prompt constants.
- sanitize_for_prompt(): strips secrets from code before sending to AI.
- format_findings_for_prompt(): serializes findings for prompt injection.
"""
from __future__ import annotations

import re

from app.scanners.normalize import CanonicalFinding

SYSTEM_SECURITY_ANALYST = (
    "You are a senior application security engineer reviewing findings from an automated "
    "security scan of a Python repository. "
    "Your tone is direct, precise, and developer-friendly — avoid jargon overload. "
    "Be concise. Ground every statement in the actual evidence provided. "
    "Never speculate beyond what the evidence supports. "
    "Never generate or reconstruct secrets, credentials, or sensitive data."
)

# Patterns to redact before sending any code context to AI
_REDACT_PATTERNS = [
    re.compile(r"(ghp_|gho_|ghs_|ghu_)[A-Za-z0-9]{36}", re.IGNORECASE),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
    re.compile(r"sk-ant-[A-Za-z0-9\-_]{20,}"),
    re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
    re.compile(r"xox[baprs]-[0-9a-zA-Z\-]{10,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)(password|secret|token|api_key)\s*[=:]\s*['\"][^'\"]{8,}['\"]"),
]


def sanitize_for_prompt(text: str) -> str:
    """Redact known secret patterns before including text in an AI prompt."""
    for pattern in _REDACT_PATTERNS:
        text = pattern.sub("[REDACTED]", text)
    return text


def format_findings_for_prompt(findings: list[CanonicalFinding], max_findings: int = 20) -> str:
    """Serialize a findings list into a compact prompt-friendly string."""
    lines = []
    for i, f in enumerate(findings[:max_findings], start=1):
        loc = f.file_path or "unknown"
        if f.line_start:
            loc += f":{f.line_start}"
        evidence = sanitize_for_prompt(f.evidence or "") if f.evidence else ""
        lines.append(
            f"{i}. [{f.severity.upper()}] {f.title}\n"
            f"   Location: {loc}\n"
            f"   Category: {f.category}\n"
            f"   Confidence: {f.confidence:.0%}\n"
            + (f"   Evidence: {evidence[:200]}\n" if evidence else "")
            + (f"   Remediation hint: {f.remediation}\n" if f.remediation else "")
        )
    return "\n".join(lines)
