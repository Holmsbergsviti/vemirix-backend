"""
Places in Python code worth a second look for the flaws Bandit cannot see.

Bandit has no rule for server-side request forgery, path traversal, or a JWT
whose signature is never checked. Each is a known call (an HTTP client, a file
open, `jwt.decode`) whose safety depends on where its argument came from and
what options it was given, which a name match cannot tell. This module finds
the calls; the triage agent reads the code around each one and decides.

It is a narrow, cheap pre-pass on purpose. Asking a model to hunt through a
whole repository is slow, costly and unrepeatable; asking it about thirty named
lines is none of those. The other languages already have taint-tracked rules
for these classes in `app/scanners/polyglot/`, so only Python is covered here.
"""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from typing import Any

from app.ai.agent.workspace import RepoWorkspace, WorkspaceError

MAX_CANDIDATES = 30

# Same reasoning as the SAST scanner's excludes: test code is not shipped.
_EXCLUDES = ("*/tests/*", "*/test/*", "*/__tests__/*", "*/spec/*", "*/migrations/*",
             "*/test_*.py", "*/*_test.py", "*/conftest.py")

_SSRF = re.compile(
    r"\b(?:requests|httpx|aiohttp|urllib3)\.(?:get|post|put|patch|delete|head|options|request|stream)\s*\("
    r"|\burlopen\s*\("
    r"|\b(?:session|http_session|http)\.(?:get|post|put|patch|delete|request)\s*\("
)
_PATH = re.compile(
    r"\b(?:send_file|send_from_directory|FileResponse|open|io\.open|os\.open|os\.remove|os\.unlink"
    r"|shutil\.(?:copy\w*|move|rmtree)|os\.path\.join|Path)\s*\("
)
_JWT = re.compile(
    r"\bjwt\.(?:decode|get_unverified_claims|get_unverified_header)\s*\("
    r"|\bverify_signature\b"
    r"|\balgorithms\s*=\s*\[[^\]]*['\"]none['\"]",
    re.IGNORECASE,
)
# A request to a URL written as a plain string literal cannot be steered,
# whatever else is passed. A path call can be, through any of its arguments
# (`os.path.join("/srv", name)`), so only a lone literal counts there.
_LITERAL_FIRST = re.compile(r"""^\s*[rRbB]{0,2}(['"])[^'"]*\1\s*[,)]""")
_LITERAL_ONLY = re.compile(r"""^\s*[rRbB]{0,2}(['"])[^'"]*\1\s*\)""")
# A file is treated as request-handling code if it touches a request object
# or registers routes. Path calls elsewhere are almost always the program's
# own files.
_HANDLER = re.compile(
    r"\brequest\.|@\w+\.(?:route|get|post|put|patch|delete)\(|\bAPIRouter\b|\bHttpRequest\b"
    r"|def \w+\(\s*request\b|\bRequest\b"
)
_USER_INPUT = re.compile(r"\brequest\b|\bargs\b|\bparams\b|\bquery\b|\bform\b|\bbody\b|\bheaders\b")

_TITLE_WORDS = {
    "ssrf": ("ssrf", "request forgery", "outbound request", "url"),
    "path_traversal": ("traversal", "path"),
    "jwt_unverified": ("jwt", "signature", "token"),
}


@dataclass
class Candidate:
    id: str
    kind: str          # ssrf | path_traversal | jwt_unverified
    file_path: str
    line: int
    code: str
    priority: int = 0


def _covered(kind: str, rel: str, line: int, findings: list[Any]) -> bool:
    words = _TITLE_WORDS[kind]
    for f in findings:
        if f.file_path != rel or f.line_start is None or abs(f.line_start - line) > 2:
            continue
        if any(w in (f.title or "").lower() for w in words):
            return True
    return False


def find_candidates(ws: RepoWorkspace, findings: list[Any]) -> list[Candidate]:
    found: list[Candidate] = []
    for rel in ws.files("*.py"):
        if any(fnmatch.fnmatch("/" + rel, pattern) for pattern in _EXCLUDES):
            continue
        try:
            lines = ws.lines(rel)
        except WorkspaceError:
            continue
        handler = any(_HANDLER.search(line) for line in lines)
        for n, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            nearby = " ".join(lines[max(0, n - 6):n])
            for kind, regex in (("jwt_unverified", _JWT), ("ssrf", _SSRF), ("path_traversal", _PATH)):
                m = regex.search(line)
                if not m:
                    continue
                literal = {"ssrf": _LITERAL_FIRST, "path_traversal": _LITERAL_ONLY}.get(kind)
                if literal and m.group(0).endswith("(") and literal.match(line[m.end():]):
                    continue
                if kind == "path_traversal" and not handler:
                    continue
                if _covered(kind, rel, n, findings):
                    continue
                # One call spread over several lines (`jwt.decode(` then
                # `options={"verify_signature": False}`) is one place to check.
                if any(c.kind == kind and c.file_path == rel and n - c.line <= 3 for c in found[-3:]):
                    continue
                priority = 2 if kind == "jwt_unverified" else int(bool(_USER_INPUT.search(nearby)))
                found.append(Candidate("", kind, rel, n, stripped[:200], priority))
                break

    # Keep the most promising ones, then present them in file order.
    found.sort(key=lambda c: -c.priority)
    kept = sorted(found[:MAX_CANDIDATES], key=lambda c: (c.file_path, c.line))
    for i, c in enumerate(kept, 1):
        c.id = f"C{i}"
    return kept
