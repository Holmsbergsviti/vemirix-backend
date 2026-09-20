"""
CVSS base-score tests.

Every vector here has a published score. That matters more than usual: the bug
this module exists to fix survived because the old test's fixture was invented
rather than taken from the API it claimed to model. It asserted
`{"score": "7.5"}` where OSV sends
`{"score": "CVSS:3.1/AV:L/AC:L/PR:L/UI:R/S:U/C:N/I:H/A:H"}`, so it confirmed the
bug instead of catching it.
"""
from __future__ import annotations

import pytest

from app.scanners.cvss import base_score, parse_vector


@pytest.mark.parametrize(("vector", "expected"), [
    # CVE-2026-28684, python-dotenv symlink following. The advisory that
    # exposed this bug in the first place.
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:R/S:U/C:N/I:H/A:H", 6.6),
    # Unauthenticated remote code execution -- the case that was being reported
    # as "medium" because the score never parsed.
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    ("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
])
def test_base_score_matches_published_value(vector, expected):
    assert base_score(vector) == expected


@pytest.mark.parametrize("vector", [
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H",  # v4: different formula
    "AV:N/AC:L/Au:N/C:P/I:P/A:P",                        # v2
    "7.5",                                               # a bare number
    "CVSS:3.1/AV:N/AC:L",                                # incomplete
    "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",      # unknown metric value
    "",
    None,
])
def test_unparseable_vectors_return_none_rather_than_a_guess(vector):
    """A caller that gets None must say it does not know, not assume medium."""
    assert base_score(vector) is None


def test_parse_vector_extracts_metrics():
    m = parse_vector("CVSS:3.1/AV:L/AC:L/PR:L/UI:R/S:U/C:N/I:H/A:H")
    assert m is not None
    assert m["AV"] == "L" and m["S"] == "U" and m["A"] == "H"


def test_scope_change_raises_the_score():
    unchanged = base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    changed = base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
    assert changed > unchanged
