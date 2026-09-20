"""
CVSS vector parsing.

Purpose:
- Turn a CVSS vector string into a numeric base score.

Why this exists: OSV reports severity as a **vector string**, not a number --
`{"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:L/PR:L/UI:R/S:U/C:N/I:H/A:H"}`
-- and the schema is explicit about it. The dependency scanner used to call
`float()` on that, which raises every time, so `cvss_score` was always null and
every dependency finding fell back to `medium`. A CVSS 9.8 remote code
execution was reported at the same severity as a missing timeout.

The unit test did not catch it because its fixture used `"score": "7.5"`. The
test encoded the same wrong belief as the code, so it confirmed the bug instead
of finding it. Fixtures for an external API should come from that API.

Implements the CVSS v3.0/v3.1 base score exactly as specified in
https://www.first.org/cvss/v3.1/specification-document (section 8.1). No
dependency: the formula is fixed, and a scoring library is a poor trade for
forty lines that can be checked against published vectors.
"""
from __future__ import annotations

import math

# Table 8.4 of the specification.
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}

_REQUIRED = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


def _roundup(value: float) -> float:
    """
    The specification's own rounding, which is not `round()`.

    Appendix A defines Roundup as "the smallest number, specified to one decimal
    place, that is equal to or higher than its input" -- computed on integers to
    avoid the float representation errors that make a naive ceiling wrong at
    values like 8.6.
    """
    integer = int(round(value * 100_000))
    if integer % 10_000 == 0:
        return integer / 100_000.0
    return (math.floor(integer / 10_000) + 1) / 10.0


def parse_vector(vector: str) -> dict[str, str] | None:
    """Split a CVSS v3.x vector into its metrics, or None if it is not one."""
    if not isinstance(vector, str):
        return None
    parts = vector.strip().split("/")
    if not parts or not parts[0].upper().startswith(("CVSS:3.0", "CVSS:3.1")):
        return None
    metrics: dict[str, str] = {}
    for part in parts[1:]:
        key, _, value = part.partition(":")
        if key and value:
            metrics[key.upper()] = value.upper()
    if not all(k in metrics for k in _REQUIRED):
        return None
    return metrics


def base_score(vector: str) -> float | None:
    """
    The CVSS v3.x base score for `vector`, or None if it cannot be computed.

    Returns None rather than a guess for v2 and v4 vectors and for anything
    malformed. A caller that gets None should say it does not know the severity,
    not assume a middling one.
    """
    m = parse_vector(vector)
    if m is None:
        return None

    scope_changed = m["S"] == "C"
    try:
        av = _AV[m["AV"]]
        ac = _AC[m["AC"]]
        pr = (_PR_CHANGED if scope_changed else _PR_UNCHANGED)[m["PR"]]
        ui = _UI[m["UI"]]
        conf, integ, avail = _CIA[m["C"]], _CIA[m["I"]], _CIA[m["A"]]
    except KeyError:
        return None

    iss = 1 - ((1 - conf) * (1 - integ) * (1 - avail))
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss

    if impact <= 0:
        return 0.0

    exploitability = 8.22 * av * ac * pr * ui
    raw = impact + exploitability
    if scope_changed:
        raw *= 1.08
    return _roundup(min(raw, 10.0))
