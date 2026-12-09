"""
JavaScript/TypeScript checks that need more than one line.

The rules in rules.py look at one line and the taint of what reaches it. These
five look at a function, or a pair of lines, because the flaw is in how the
code is put together rather than in a single call:

- VX-JS-PROTO   a recursive merge that copies every key, `__proto__` included,
                into the target: prototype pollution.
- VX-JS-HTMLGEN a function that turns text into HTML by wrapping captured text
                in tags (`'<strong>$1</strong>'`) and never escapes it: stored
                XSS when the text is a comment or a profile field.
- VX-JS-REDOS   a regular expression with a quantified group whose body is
                itself one quantified atom (`([a-z.]+)*@`): catastrophic
                backtracking on a crafted string.
- VX-JS-JWT-ALG a token's own header choosing how it is verified
                (`hmac(header.alg, ...)` after decoding it): `alg: none`, or
                any value the code has no branch for, can skip the check.
- VX-JS-MASS    client-chosen field names written to the database
                (`Object.assign(user, req.body)`, or the keys of `req.body`
                filtered only against the table's own columns).

Each is narrow on purpose. They are judged against real repositories in
docs/scanning.md, and a rule that fires on every config helper is muted by its
first reader.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from app.scanners.polyglot.context import fixed_sql_names, is_comment
from app.scanners.polyglot.flow import SourceFile


@dataclass(frozen=True)
class Hit:
    rule: str
    line: int


# ── Prototype pollution ─────────────────────────────────────────────────────

_KEY_LOOP = re.compile(
    r"for\s*\(\s*(?:const|let|var)\s+(?P<k>[\w$]+)\s+(?:of\s+Object\.(?:keys|entries)\(|in\s+)"
)
_PROTO_GUARD = re.compile(
    r"__proto__|['\"]constructor['\"]|['\"]prototype['\"]|hasOwn(?:Property)?\b|Object\.create\(\s*null"
    r"|isSafeKey|isPrototypePolluted|BLOCKED_KEYS|FORBIDDEN_KEYS|UNSAFE_KEYS|Object\.defineProperty"
)


def _proto(src: SourceFile) -> list[Hit]:
    out: list[Hit] = []
    for fn in src.defs:
        body = src.lines[fn.line - 1:fn.end]
        text = "\n".join(body)
        loop = _KEY_LOOP.search(text)
        if not loop or _PROTO_GUARD.search(text):
            continue
        key = re.escape(loop.group("k"))
        rest = "\n".join(body[1:])
        # The merge recurses into the destination's own value at that key:
        # `merge(target[key], value)`. With key "__proto__" that destination is
        # Object.prototype. Copying into a fresh `{}` (a clone) never recurses
        # into the destination, and a write there only touches the new object.
        dest = {
            m.group(1) for m in re.finditer(rf"\b{re.escape(fn.name)}\s*\(\s*([\w$]+)\[\s*{key}\s*\]", rest)
        }
        if not dest:
            continue
        write = re.compile(rf"(?<![\w$])(?:{'|'.join(map(re.escape, dest))})\[\s*{key}\s*\]\s*=(?!=)")
        for offset, line in enumerate(body):
            if write.search(line):
                out.append(Hit("VX-JS-PROTO", fn.line + offset))
                break
    return out


# ── HTML built from text without escaping ───────────────────────────────────

# `.replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')`: captured text put inside a tag.
_WRAP_CAPTURE = re.compile(r"""\.replace\(\s*/.+/[gimsuy]*\s*,\s*(['"`])[^'"`]*<[a-zA-Z][^'"`]*\$[1-9&][^'"`]*\1""")
_ESCAPES = re.compile(r"(?i)\b(?:escape\w*|sanitiz\w*|DOMPurify|purify|encode\w*|he\.encode|xss|filterXSS)\s*\(")


def _html_gen(src: SourceFile) -> list[Hit]:
    out: list[Hit] = []
    for fn in src.defs:
        body = src.lines[fn.line - 1:fn.end]
        if _ESCAPES.search("\n".join(body)):
            continue
        for offset, line in enumerate(body):
            if _WRAP_CAPTURE.search(line):
                out.append(Hit("VX-JS-HTMLGEN", fn.line + offset))
                break
    return out


# ── ReDoS ───────────────────────────────────────────────────────────────────

_ATOM = r"(?:\[(?:\\.|[^\]\\])+\]|\\[wdsWDS]|\.)"
# A group whose body is one quantified atom, optionally followed by one optional
# atom, and which is itself quantified: `([a-z.]+)*`, `(\w+\s?)+`, `(.*)+`.
_NESTED = re.compile(rf"\((?:\?:)?{_ATOM}[+*](?:{_ATOM}\?)?\)(?:[+*]|\{{\d*,\}})")
_REGEX_LITERAL = re.compile(r"""(?:^|[=(,:!&|?;{}\[]|\breturn)\s*/((?:\\.|\[(?:\\.|[^\]\\])*\]|[^/\\\n\[])+)/[gimsuyd]*""")
_NEW_REGEXP = re.compile(r"""\bnew\s+RegExp\(\s*(['"`])((?:\\.|(?!\1).)+)\1""")


def _redos(src: SourceFile) -> list[Hit]:
    out: list[Hit] = []
    for lineno, line in enumerate(src.lines, start=1):
        if is_comment(line, "javascript"):
            continue
        bodies = [m.group(1) for m in _REGEX_LITERAL.finditer(line)]
        bodies += [m.group(2).replace("\\\\", "\\") for m in _NEW_REGEXP.finditer(line)]
        if any(_NESTED.search(b) for b in bodies):
            out.append(Hit("VX-JS-REDOS", lineno))
    return out


# ── JWT algorithm taken from the token ──────────────────────────────────────

_DECODED = re.compile(
    r"(?:const|let|var)?\s*(?P<name>[\w$]+)\s*=\s*[^;]*\b(?:JSON\.parse|fromB64\w*|b64\w*[Dd]ecode|base64\w*[Dd]ecode"
    r"|atob|decode\w*|parse\w*)\s*\("
)
_LITERAL_ASSIGN = re.compile(r"(?:const|let|var)?\s*(?P<name>[\w$]+)\s*=\s*\{")
_ALG_PINNED = re.compile(r"\.alg\s*!==?\s*['\"]|['\"]\w+['\"]\s*!==?\s*[\w$.]+\.alg\b|\balgorithms\s*:")
_VERIFIES = re.compile(r"\b(?:timingSafeEqual|createHmac|createVerify|crypto\.verify|subtle\.verify)\b")


def _jwt_alg(src: SourceFile) -> list[Hit]:
    text = "\n".join(src.lines)
    if not _VERIFIES.search(text) or _ALG_PINNED.search(text):
        return []
    decoded: set[str] = set()
    for lineno, line in enumerate(src.lines, start=1):
        lit = _LITERAL_ASSIGN.search(line)
        if lit:
            decoded.discard(lit.group("name"))
        dec = _DECODED.search(line)
        if dec:
            decoded.add(dec.group("name"))
        for name in decoded:
            # The header's alg handed to a call: it picks the verification.
            if re.search(rf"\(\s*{re.escape(name)}\.alg\b|,\s*{re.escape(name)}\.alg\b", line):
                return [Hit("VX-JS-JWT-ALG", lineno)]
    return []


# ── Mass assignment ─────────────────────────────────────────────────────────

_ASSIGN_BODY = re.compile(
    r"\bObject\.assign\(\s*(?!\{\s*\})[\w$.]+\s*,\s*req\.body\s*\)"
    r"|(?<![Hh]ash)(?<![Hh]mac)\.(?:create|insert|update|build|set|bulkCreate|insertOne)\(\s*(?:\{\s*\.\.\.\s*)?req\.body\s*\}?\s*[,)]"
    r"|\bnew\s+[A-Z]\w*\(\s*(?:\{\s*\.\.\.\s*)?req\.body\s*\}?\s*\)"
)
_SQL_WRITE = re.compile(r"(?i)\b(?:UPDATE\s+[\w.`\"]+\s+SET|INSERT\s+INTO)\b")


def _mass(src: SourceFile) -> list[Hit]:
    out: list[Hit] = []
    states = fixed_sql_names(src.lines)
    for lineno, line in enumerate(src.lines, start=1):
        if is_comment(line, "javascript"):
            continue
        computed = states[lineno - 1][1]
        if _ASSIGN_BODY.search(line):
            out.append(Hit("VX-JS-MASS", lineno))
        elif computed and _SQL_WRITE.search(line) and any(
            re.search(rf"\$\{{\s*{re.escape(n)}\s*\}}", line) for n in computed
        ):
            out.append(Hit("VX-JS-MASS", lineno))
    return out


CHECKS = (_proto, _html_gen, _redos, _jwt_alg, _mass)

RULE_TEXT: dict[str, tuple[str, str, int, str, str, str]] = {
    # id: (title, severity, cwe, why, fix, confidence)
    "VX-JS-PROTO": (
        "Prototype pollution in a recursive merge", "high", 1321,
        "The merge copies every key of the source, `__proto__` and `constructor` "
        "included. Merging client JSON such as {\"__proto__\": {\"isAdmin\": true}} "
        "adds that property to every object in the process.",
        "Skip `__proto__`, `constructor` and `prototype` keys, copy only own "
        "properties, or merge into Object.create(null). Prefer a maintained "
        "library's merge.", "medium",
    ),
    "VX-JS-HTMLGEN": (
        "HTML built from text without escaping", "high", 79,
        "The function wraps captured text in HTML tags and never escapes it. When "
        "that text is a comment, a name or any stored user field, a <script> or "
        "an onerror= attribute in it runs in every visitor's browser (stored XSS).",
        "Escape the text first (&, <, >, \", ') and apply the markup to the escaped "
        "string, or use a Markdown library with sanitising on.", "medium",
    ),
    "VX-JS-REDOS": (
        "Regular expression with catastrophic backtracking (ReDoS)", "medium", 1333,
        "A quantified group whose body is itself repeated, like ([a-z.]+)*, can "
        "match the same text in exponentially many ways. A crafted string of a "
        "few dozen characters holds the event loop for seconds or minutes.",
        "Remove the nested quantifier (([a-z.]+)* is just [a-z.]*), cap the input "
        "length before matching, or use a linear-time engine (re2).", "medium",
    ),
    "VX-JS-JWT-ALG": (
        "Token header chooses its own verification algorithm", "critical", 347,
        "The algorithm is read from the token being verified and passed on to the "
        "signature check. `alg: none`, or any value the code has no branch for, "
        "can make the expected signature empty and let a forged token through.",
        "Fix the algorithm in code (reject any header whose alg is not the one you "
        "sign with) or use a JWT library with algorithms: ['HS256'].", "high",
    ),
    "VX-JS-MASS": (
        "Mass assignment: client chooses which fields are written", "high", 915,
        "Fields from the request body are written to the record without a fixed "
        "list of what a client may change, so a request can also set columns "
        "such as role, is_admin or a balance.",
        "Copy named fields one by one, or filter the body's keys against a fixed "
        "allow-list written in the code (not the table's own columns).", "medium",
    ),
}
