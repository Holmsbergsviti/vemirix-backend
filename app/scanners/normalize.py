"""
Findings normalization.

Purpose:
- Converts raw scanner outputs into Vemirix's unified finding schema.
- Deduplicates obvious duplicates and standardizes severity/confidence fields.
- Masks credential material before anything is persisted or sent to a model.

Masking is unconditional. An earlier version only masked findings whose
category was exactly "secrets", which meant Bandit's hardcoded-password checks
(category "auth") stored the raw source line — the password in clear text — in
the database and rendered it in the UI. Nothing downstream of this module ever
sees an unmasked credential again, so this is the only place that has to be
right.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from app.scanners.base import RawFinding

# ── Severity mapping ───────────────────────────────────────────────────────────

_SEVERITY_MAP: dict[str, str] = {
    # bandit
    "high": "high",
    "medium": "medium",
    "low": "low",
    # pip-audit / OSV
    "critical": "critical",
    "moderate": "medium",
    "important": "high",
    # internal
    "info": "info",
    "informational": "info",
    "none": "info",
}

_CONFIDENCE_MAP: dict[str, float] = {
    "high": 0.95,
    "medium": 0.75,
    "low": 0.55,
}

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Categories whose evidence may contain a live credential.
_CREDENTIAL_CATEGORIES = {"secrets", "auth"}


def _map_severity(raw: str) -> str:
    return _SEVERITY_MAP.get(raw.lower(), "medium")


def _map_confidence(raw: str | None) -> float:
    if raw is None:
        return 0.8
    return _CONFIDENCE_MAP.get(raw.lower(), 0.8)


def _resolve_confidence(raw: RawFinding) -> float:
    """
    Turn the scanner's own high/medium/low judgement into a number.

    Every scanner reports its confidence as a label in `extra`; the numeric
    field on RawFinding is only a fallback. Reading the float directly — as
    this module used to — meant every finding in the product carried the
    dataclass default of 0.80, and _map_confidence was dead code.
    """
    label = raw.extra.get("confidence")
    if isinstance(label, str):
        return _map_confidence(label)
    if isinstance(label, (int, float)):
        return float(label)
    return raw.confidence


# ── Secrets masking ────────────────────────────────────────────────────────────

# Credential formats recognisable on sight. Masked in every finding, whatever
# scanner produced it and whatever category it was filed under.
_ALWAYS_MASK = [
    re.compile(r"(ghp_|gho_|ghs_|ghu_)[A-Za-z0-9]{20,}"),
    re.compile(r"sk-ant-[A-Za-z0-9\-_]{20,}"),
    # Long form only, because this one runs against SAST evidence too and a
    # short `sk-` prefix appears in ordinary code. The short form is applied to
    # credential findings below, where any `sk-` literal is the secret.
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
    re.compile(r"sk_(live|test)_[0-9a-zA-Z]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
    re.compile(r"xox[baprs]-[0-9a-zA-Z\-]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
    # The body of a PEM block, never the header — the header is what makes the
    # finding readable, the base64 beneath it is the key itself.
    re.compile(r"^[A-Za-z0-9+/]{40,}={0,2}$", re.MULTILINE),
]

# Applied only to credential findings, where a quoted literal next to a
# password-ish name is the secret by definition. Left off SAST evidence so
# ordinary code is not mangled into unreadability.
_CREDENTIAL_ONLY_MASK = [
    re.compile(r"""(?i)((?:password|passwd|pwd|secret|token|api_key|apikey|auth)\s*[=:]{1,2}\s*['"])([^'"]{6,})(['"])"""),
    re.compile(r"sk-[A-Za-z0-9]{4,}"),
    re.compile(r"(gh[pousr]_)[A-Za-z0-9]{8,}"),
    re.compile(r"(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{32,}={0,2})(?![A-Za-z0-9+/])"),
]

_REDACTED = "****REDACTED****"


def _redact(match: re.Match) -> str:
    """Keep a short recognisable prefix so the finding is still identifiable."""
    if match.lastindex and match.lastindex >= 3:
        # keyword-assignment form: (prefix)(value)(closing quote)
        return f"{match.group(1)}{match.group(2)[:2]}{_REDACTED}{match.group(3)}"
    whole = match.group(0)
    keep = whole[:4] if len(whole) > 12 else ""
    return f"{keep}{_REDACTED}"


def _mask_evidence(evidence: str | None, category: str) -> str | None:
    if evidence is None:
        return evidence
    result = evidence
    for pattern in _ALWAYS_MASK:
        result = pattern.sub(_redact, result)
    if category in _CREDENTIAL_CATEGORIES:
        for pattern in _CREDENTIAL_ONLY_MASK:
            result = pattern.sub(_redact, result)
    return result


def mask_source(text: str) -> str:
    """
    Mask anything credential-shaped in raw source before it leaves the worker.

    The strict, credential-category masks are used on purpose: this is for
    code read by the triage agent, where an over-masked hash costs nothing
    and an unmasked key would be sent to a model provider.
    """
    return _mask_evidence(text, "secrets") or ""


# ── Canonical finding ──────────────────────────────────────────────────────────

@dataclass
class CanonicalFinding:
    """Normalized finding ready for DB insertion."""

    scanner: str
    category: str
    severity: str
    confidence: float
    title: str
    description: str
    fingerprint: str
    file_path: str | None = None
    line_start: int | None = None
    line_end: int | None = None
    evidence: str | None = None   # always masked
    remediation: str | None = None
    cve_id: str | None = None
    cvss_score: float | None = None
    specificity: int = 0
    commit_sha: str | None = None   # set only for findings that live in git history
    # Set by the AI triage agent: "exploitable", "needs_review" or
    # "not_exploitable", with its reasoning. Not-exploitable findings are also
    # suppressed: kept and shown on request, left out of the score and report.
    # agent_reported marks an issue the agent found that no scanner reported.
    agent_verdict: str | None = None
    agent_rationale: str | None = None
    agent_reported: bool = False
    suppressed: bool = False
    suppressed_reason: str | None = None


# ── Normalization ──────────────────────────────────────────────────────────────

def _collapse_credential_duplicates(findings: list[CanonicalFinding]) -> list[CanonicalFinding]:
    """
    Keep one finding per credential per line.

    A single hardcoded Stripe key can be reported four times: by the named
    Stripe pattern, by the generic `secret = "..."` rule, by the entropy
    detector, and by Bandit's B105. They are the same credential and the same
    fix; three of the four tell the reader nothing the first did not. The most
    specific detector wins, because it is the one that names what to rotate.

    Only credential categories are collapsed. Two different SAST findings on
    one line are usually two different problems — `requests.get(url,
    verify=False)` is both a TLS failure and a missing timeout, and a user
    fixing one should still see the other.
    """
    best: dict[tuple[str, int, str | None], CanonicalFinding] = {}
    passthrough: list[CanonicalFinding] = []

    for f in findings:
        if f.category not in _CREDENTIAL_CATEGORIES or f.file_path is None or f.line_start is None:
            passthrough.append(f)
            continue
        # History findings sit at the line a credential had in an old commit,
        # which can be the same file and line as a different credential today.
        # They are separate secrets to rotate, so they never collapse together.
        key = (f.file_path, f.line_start, f.commit_sha)
        incumbent = best.get(key)
        if incumbent is None or (
            (f.specificity, -_SEVERITY_ORDER.get(f.severity, 9), f.confidence)
            > (incumbent.specificity, -_SEVERITY_ORDER.get(incumbent.severity, 9), incumbent.confidence)
        ):
            best[key] = f

    return passthrough + list(best.values())


def normalize(raw_findings: list[RawFinding]) -> list[CanonicalFinding]:
    """Convert raw scanner outputs to canonical findings, deduplicating as we go."""
    seen: set[str] = set()
    result: list[CanonicalFinding] = []

    for raw in raw_findings:
        fp = raw.fingerprint()
        if fp in seen:
            continue
        seen.add(fp)

        result.append(CanonicalFinding(
            scanner=raw.scanner,
            category=raw.category,
            severity=_map_severity(raw.severity),
            confidence=_resolve_confidence(raw),
            title=raw.title,
            description=raw.description,
            file_path=raw.file_path,
            line_start=raw.line_start,
            line_end=raw.line_end,
            evidence=_mask_evidence(raw.evidence, raw.category),
            remediation=raw.remediation,
            cve_id=raw.cve_id,
            cvss_score=raw.cvss_score,
            fingerprint=fp,
            specificity=raw.specificity,
            commit_sha=raw.commit_sha,
        ))

    result = _collapse_credential_duplicates(result)
    result.sort(key=lambda f: (_SEVERITY_ORDER.get(f.severity, 5), f.file_path or "", f.line_start or 0))
    return result
