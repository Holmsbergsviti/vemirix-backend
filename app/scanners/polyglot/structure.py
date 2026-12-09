"""
Checks that need more than one line: what a helper function does, what a
template prints, how a regular expression is built.

The line rules in rules.py see a sink and what reaches it. Three classes of
bug have no such line:

- **Prototype pollution through the repository's own merge.** `deepMerge(prefs,
  req.body)` is harmless or critical depending on the body of `deepMerge`, in
  another file. A helper that walks the source's keys, recurses (or follows a
  dotted path) and writes `target[key] = ...` without refusing `__proto__`,
  `constructor` and `prototype` is unsafe; a call that hands it request input
  is the finding.
- **XSS through a template's raw output.** `<%- c.html %>` in an EJS view is
  only as safe as whatever the route put in `html`. Bound to a call of the
  repository's `formatDescription()`, which escapes first, it is fine; bound to
  `renderComment()`, which wraps `**bold**` in `<strong>` without escaping, it
  is stored XSS. Raw outputs in EJS (`<%-`), Handlebars (`{{{ }}}`), Nunjucks
  (`| safe`) and Pug (`!=`, `!{}`) are resolved by the name they print against
  the values the JavaScript binds to that name.
- **Regular expressions that backtrack exponentially (ReDoS).** A group that
  repeats, around something that itself repeats and can match the same text two
  ways -- `([a-z0-9_.+-]+)*@` -- takes 2^n steps on a near-miss input of n
  characters. One request with a long almost-email stops a Node process for
  every other user. Go is not checked: its RE2 engine runs in linear time.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from app.scanners.base import RawFinding
from app.scanners.polyglot.context import _SANITIZER, FileContext, is_comment
from app.scanners.polyglot.flow import FunctionDef, SourceFile

_LANGUAGE_NAME = "JavaScript / TypeScript"

# ── Prototype pollution ─────────────────────────────────────────────────────

_KEY_WALK = re.compile(
    r"\bObject\.(?:keys|entries|getOwnPropertyNames)\s*\(|\bfor\s*\(\s*(?:const|let|var)\s+[\w$\[\], ]+\s+(?:in|of)\b"
    r"|\bReflect\.ownKeys\s*\(|\.split\s*\(\s*['\"][./]['\"]\s*\)"
)
_COMPUTED_WRITE = re.compile(r"[\w$\]]\s*\[\s*[\w$]+\s*\]\s*=(?![=>])")
_PROTO_GUARD = re.compile(
    r"__proto__|['\"]constructor['\"]|['\"]prototype['\"]|\bprototype\b|hasOwnProperty|Object\.hasOwn\b"
    r"|Object\.create\s*\(\s*null|isSafeKey|isPrototypePolluted|(?i:forbidden|blocked|unsafe)_?keys"
)


_WRITE_BASE = re.compile(r"(?<![\w$.\]])([A-Za-z_$][\w$]*)\s*\[\s*[\w$]+\s*\]\s*=(?![=>])")


def _writes_only_fresh_objects(text: str) -> bool:
    """Every `x[key] = ...` writes into a local made here as `{}` or `[]`."""
    bases = _WRITE_BASE.findall(text)
    if not bases or len(bases) != len(_COMPUTED_WRITE.findall(text)):
        return False  # some write goes through a member chain (`a.b[k] =`, `t[k][j] =`)
    return all(
        re.search(rf"\b(?:const|let|var)\s+{re.escape(b)}\s*=\s*(?:\{{\s*\}}|\[\s*\])", text)
        for b in set(bases)
    )


def unsafe_mergers(files: list[SourceFile]) -> dict[str, FunctionDef]:
    """JavaScript functions that copy keys into an object without a prototype guard."""
    found: dict[str, FunctionDef] = {}
    for src in files:
        if src.language != "javascript":
            continue
        for fn in src.defs:
            if fn.end - fn.line > 60 or fn.arrow_expr is not None:
                continue
            body = src.lines[fn.line - 1: fn.end]
            text = "\n".join(body)
            recursive = any(re.search(rf"(?<![\w$.]){re.escape(fn.name)}\s*\(", line) for line in body[1:])
            dotted = bool(re.search(r"\.split\s*\(\s*['\"][./]['\"]\s*\)", text))
            if not (recursive or dotted):
                continue
            if not (_KEY_WALK.search(text) and _COMPUTED_WRITE.search(text)):
                continue
            if _writes_only_fresh_objects(text):
                continue  # cloneDeep: copies into a new {} and never walks into the caller's object
            if _PROTO_GUARD.search(text):
                continue
            found.setdefault(fn.name, fn)
    return found


def prototype_pollution(
    files: list[SourceFile], contexts: dict[str, FileContext], make: Callable[..., RawFinding],
) -> list[RawFinding]:
    mergers = unsafe_mergers(files)
    if not mergers:
        return []
    out: list[RawFinding] = []
    for src in files:
        if src.language != "javascript":
            continue
        ctx = contexts[src.rel]
        for call in src.calls:
            fn = mergers.get(call.name)
            if fn is None or (src.rel == fn.file and fn.line <= call.line <= fn.end):
                continue
            # The first argument is the target; input arriving as any later one
            # is what gets walked.
            sources = call.args[1:] if len(call.args) > 1 else call.args
            if not any(ctx.tainted(arg, call.line) and not _SANITIZER.search(arg) for arg in sources):
                continue
            line = src.lines[call.line - 1]
            out.append(make(
                rule_id="VX-JS-PROTO-MERGE", title="Request input deep-merged by a helper without a prototype guard",
                severity="high", cwe=1321, rel=src.rel, line=call.line, evidence=line,
                description=(
                    f"`{fn.name}()` (defined at {fn.file}:{fn.line}) copies every key of its source "
                    "into the target, recursing into nested objects, and never refuses `__proto__`, "
                    "`constructor` or `prototype`. Here it is given request input, so a body such as "
                    '`{"__proto__": {"isAdmin": true}}` writes to Object.prototype: every object in '
                    "the process inherits the attacker's properties until it restarts."
                ),
                fix=(
                    f"In `{fn.name}()`, skip the keys `__proto__`, `constructor` and `prototype` "
                    "(or copy only keys the target already owns), and merge only the fields this "
                    "route expects."
                ),
            ))
    return out


# ── Template raw output ─────────────────────────────────────────────────────

TEMPLATE_EXTENSIONS = {".ejs": "ejs", ".hbs": "handlebars", ".handlebars": "handlebars",
                       ".njk": "nunjucks", ".pug": "pug", ".jade": "pug"}

_RAW_OUTPUT: dict[str, re.Pattern[str]] = {
    "ejs": re.compile(r"<%-\s*(?P<expr>(?:(?!%>).)+?)\s*-?%>"),
    "handlebars": re.compile(r"\{\{\{\s*(?P<expr>[^}]+?)\s*\}\}\}"),
    "nunjucks": re.compile(r"\{\{\s*(?P<expr>[^}|]+?)\s*\|\s*safe\s*\}\}"),
    "pug": re.compile(r"(?:^\s*[\w.#:-]*(?:\([^)]*\))?\s*!=\s*(?P<expr>.+)$)|!\{(?P<expr2>[^}]+)\}"),
}
_NOT_DATA = re.compile(r"^\s*(?:include|block|partial|>|body\b|yield\b|content\b|defineContent|layout)\b|\binclude\s*\(")

# A function that returns HTML: a tag inside a string literal, or a markdown
# renderer. Whether it escapes first decides which kind it is.
_HTML_LITERAL = re.compile(r"""["'`][^"'`\n]*<\/?[a-zA-Z][\w-]*(?:\s[^"'`<>]*)?>""")
_MARKDOWN = re.compile(r"\bmarked(?:\.parse)?\s*\(|\bmd\.render\s*\(|\bmarkdownIt\b|\.makeHtml\s*\(|\bmicromark\s*\(")
_ESCAPES = re.compile(
    r"\b(?:escape\w*|esc\w*|encode\w*|sanitiz\w*|xss|purify|htmlspecialchars)\s*\(|\bDOMPurify\b|\bhe\.(?:encode|escape)\b"
    r"|\.replace\s*\(\s*/\[?[^/\n]*[&<][^/\n]*\]?/[gimsuy]*\s*,|\btextContent\b|\bcreateTextNode\b"
)


@dataclass(frozen=True)
class _Builder:
    name: str
    file: str
    line: int
    escapes: bool


def html_builders(files: list[SourceFile]) -> dict[str, _Builder]:
    builders: dict[str, _Builder] = {}
    for src in files:
        if src.language != "javascript":
            continue
        for fn in src.defs:
            if fn.end - fn.line > 80:
                continue
            body = fn.arrow_expr if fn.arrow_expr is not None else "\n".join(src.lines[fn.line - 1: fn.end])
            if not (_HTML_LITERAL.search(body) or _MARKDOWN.search(body)):
                continue
            escapes = bool(_ESCAPES.search(body))
            prior = builders.get(fn.name)
            # Two definitions of one name: trust neither to be the safe one.
            builders[fn.name] = _Builder(fn.name, src.rel, fn.line, escapes and (prior is None or prior.escapes))
    return builders


def _bindings(files: list[SourceFile], key: str) -> Iterator[tuple[SourceFile, int, str]]:
    """(file, line, value expression) for every place JavaScript binds `key`."""
    prop = re.compile(rf"(?<![\w$.'\"]){re.escape(key)}\s*:\s*(?P<rhs>[^,}}\n]+)")
    assign = re.compile(rf"(?:\blocals\.|(?<![\w$.])(?:const|let|var)\s+){re.escape(key)}\s*=(?![=>])\s*(?P<rhs>[^;\n]+)")
    shorthand = re.compile(rf"[{{,]\s*{re.escape(key)}\s*(?=[,}}])")
    for src in files:
        if src.language != "javascript":
            continue
        for lineno, line in enumerate(src.lines, start=1):
            if is_comment(line, "javascript"):
                continue
            for m in prop.finditer(line):
                yield src, lineno, m.group("rhs").strip()
            for m in assign.finditer(line):
                yield src, lineno, m.group("rhs").strip()
            if shorthand.search(line) and re.search(r"\b(?:render|locals)\b", line):
                yield src, lineno, key


def template_xss(
    templates: list[tuple[str, str, list[str]]], files: list[SourceFile],
    contexts: dict[str, FileContext], make: Callable[..., RawFinding],
) -> list[RawFinding]:
    """Raw template output bound to unescaped HTML or to request input."""
    if not templates:
        return []
    builders = html_builders(files)
    call = re.compile(r"(?<![\w$.])([\w$]+)\s*\(")
    verdicts: dict[str, str | None] = {}

    def judge(key: str) -> str | None:
        """Why printing `key` raw is unsafe, or None."""
        if key in verdicts:
            return verdicts[key]
        reason = None
        for src, lineno, rhs in _bindings(files, key):
            names = [m.group(1) for m in call.finditer(rhs)]
            unsafe = [builders[n] for n in names if n in builders and not builders[n].escapes]
            if unsafe:
                b = unsafe[0]
                reason = (
                    f"`{key}` is set at {src.rel}:{lineno} from `{b.name}()` ({b.file}:{b.line}), "
                    "which builds HTML from its argument without escaping it first"
                )
                break
            if _MARKDOWN.search(rhs) and not _ESCAPES.search(rhs):
                reason = f"`{key}` is set at {src.rel}:{lineno} from a markdown renderer with no sanitiser"
                break
            safe = any(n in builders and builders[n].escapes for n in names) or _ESCAPES.search(rhs)
            ctx = contexts.get(src.rel)
            if not safe and ctx is not None and ctx.tainted(rhs, lineno) and not _SANITIZER.search(rhs):
                reason = f"`{key}` is set at {src.rel}:{lineno} from request input"
                break
        verdicts[key] = reason
        return reason

    out: list[RawFinding] = []
    for rel, engine, lines in templates:
        pattern = _RAW_OUTPUT[engine]
        for lineno, line in enumerate(lines, start=1):
            for m in pattern.finditer(line):
                expr = (m.group("expr") or (m.groupdict().get("expr2") or "")).strip()
                if not expr or _NOT_DATA.search(expr):
                    continue
                key = re.findall(r"[A-Za-z_$][\w$]*", expr.split("(")[0])
                if not key:
                    continue
                reason = judge(key[-1])
                if not reason:
                    continue
                out.append(make(
                    rule_id="VX-JS-XSS-TEMPLATE", title="Unescaped HTML printed by a template",
                    severity="high", cwe=79, rel=rel, line=lineno, evidence=line,
                    description=(
                        f"`{m.group(0).strip()}` prints its value without escaping. {reason}, so "
                        "markup in it -- a comment, a profile field -- reaches every visitor's browser "
                        "as script (stored XSS)."
                    ),
                    fix=(
                        "Print with the escaping form (`<%= %>`, `{{ }}`), or escape the text before "
                        "adding markup: run the input through an HTML escaper first, then apply the "
                        "formatting. For rich text, sanitise the final HTML with DOMPurify or sanitize-html."
                    ),
                ))
    return out


# ── Regular expressions with exponential backtracking ──────────────────────

_UNIVERSE = frozenset(chr(c) for c in range(32, 127)) | {"\t", "\n", "\r", "\x00"}  # \x00: anything else
_DIGITS = frozenset("0123456789")
_WORD = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_") | _DIGITS | {"\x00"}
_SPACE = frozenset(" \t\n\r\x00")
_CLASS_ESCAPES = {
    "d": _DIGITS, "D": _UNIVERSE - _DIGITS, "w": _WORD, "W": _UNIVERSE - _WORD,
    "s": _SPACE, "S": _UNIVERSE - _SPACE,
}
_INF = 10**9


@dataclass
class _Item:
    chars: frozenset[str]
    lo: int
    hi: int
    text: str
    group: list[list[_Item]] | None = None   # alternatives, for a group
    atomic: bool = False


class _RegexParser:
    """Just enough of a regex parser to see which repetitions nest."""

    def __init__(self, src: str) -> None:
        self.s = src
        self.i = 0

    def parse(self) -> list[list[_Item]]:
        alts = self._alternatives()
        return alts

    def _alternatives(self) -> list[list[_Item]]:
        alts: list[list[_Item]] = [[]]
        while self.i < len(self.s):
            c = self.s[self.i]
            if c == ")":
                break
            if c == "|":
                self.i += 1
                alts.append([])
                continue
            start = self.i
            item = self._atom()
            if item is None:
                continue
            self._quantifier(item)
            item.text = self.s[start: self.i]
            alts[-1].append(item)
        return alts

    def _atom(self) -> _Item | None:
        s, c = self.s, self.s[self.i]
        if c in "^$":
            self.i += 1
            return None
        if c == "(":
            self.i += 1
            atomic = lookaround = False
            if s.startswith("?", self.i):
                if s.startswith("?>", self.i):
                    atomic, self.i = True, self.i + 2
                elif s[self.i: self.i + 2] in ("?=", "?!") or s[self.i: self.i + 3] in ("?<=", "?<!"):
                    lookaround = True
                    self.i += 3 if s[self.i + 1] == "<" else 2
                elif s.startswith("?<", self.i) or s.startswith("?P<", self.i) or s.startswith("?'", self.i):
                    end = s.find(">" if s[self.i + 1] != "'" else "'", self.i + 2)
                    self.i = end + 1 if end > 0 else self.i + 2
                else:
                    end = self.i + 1
                    while end < len(s) and s[end] not in ":)":
                        end += 1
                    self.i = end + 1 if end < len(s) and s[end] == ":" else end
            alts = self._alternatives()
            if self.i < len(s) and s[self.i] == ")":
                self.i += 1
            if lookaround:
                return None
            chars = frozenset().union(*(it.chars for alt in alts for it in alt)) if any(alts) else frozenset()
            lo = min((sum(it.lo for it in alt) for alt in alts), default=0)
            return _Item(chars, lo, 1, "", group=alts, atomic=atomic)
        if c == "[":
            return _Item(self._char_class(), 1, 1, "")
        if c == "\\":
            nxt = s[self.i + 1: self.i + 2]
            self.i += 2
            if nxt in _CLASS_ESCAPES:
                return _Item(_CLASS_ESCAPES[nxt], 1, 1, "")
            if nxt in ("b", "B", "A", "z", "Z", "G"):
                return None
            if nxt.isdigit() or nxt in ("k",):
                return _Item(_UNIVERSE, 1, 1, "")
            if nxt in ("u", "x"):
                self.i += 4 if nxt == "u" else 2
                return _Item(frozenset({"\x00"}), 1, 1, "")
            if nxt in ("p", "P"):
                if s[self.i: self.i + 1] == "{":
                    self.i = s.find("}", self.i) + 1 or len(s)
                return _Item(_WORD | {"\x00"}, 1, 1, "")
            return _Item(frozenset({{"n": "\n", "t": "\t", "r": "\r"}.get(nxt, nxt)}), 1, 1, "")
        self.i += 1
        if c == ".":
            return _Item(_UNIVERSE - {"\n"}, 1, 1, "")
        return _Item(frozenset({c}), 1, 1, "")

    def _char_class(self) -> frozenset[str]:
        s = self.s
        self.i += 1
        negate = s.startswith("^", self.i)
        if negate:
            self.i += 1
        chars: set[str] = set()
        first = True
        prev: str | None = None
        while self.i < len(s) and (s[self.i] != "]" or first):
            first = False
            c = s[self.i]
            if c == "\\" and self.i + 1 < len(s):
                nxt = s[self.i + 1]
                self.i += 2
                if nxt in _CLASS_ESCAPES:
                    chars |= _CLASS_ESCAPES[nxt]
                    prev = None
                    continue
                c = {"n": "\n", "t": "\t", "r": "\r"}.get(nxt, nxt)
                if nxt in ("u", "x"):
                    self.i += 4 if nxt == "u" else 2
                    c = "\x00"
            else:
                self.i += 1
            if c == "-" and prev is not None and self.i < len(s) and s[self.i] != "]":
                hi = s[self.i]
                self.i += 1
                if hi == "\\" and self.i < len(s):
                    hi = s[self.i]
                    self.i += 1
                chars |= {chr(x) for x in range(ord(prev), ord(hi) + 1) if chr(x) in _UNIVERSE} or {"\x00"}
                prev = None
                continue
            chars.add(c)
            prev = c
        self.i += 1  # the closing ]
        return frozenset(_UNIVERSE - chars) if negate else frozenset(chars)

    def _quantifier(self, item: _Item) -> None:
        s = self.s
        if self.i >= len(s):
            return
        c = s[self.i]
        if c in "*+?":
            item.lo, item.hi = {"*": (0, _INF), "+": (1, _INF), "?": (0, 1)}[c]
            self.i += 1
        elif c == "{":
            m = re.match(r"\{(\d*)(,?)(\d*)\}", s[self.i:])
            if not m:
                return
            lo = int(m.group(1) or 0)
            hi = _INF if m.group(2) and not m.group(3) else int(m.group(3) or lo)
            item.lo, item.hi = item.lo * lo, _INF if hi == _INF else hi
            self.i += m.end()
        else:
            return
        if self.i < len(s) and s[self.i] == "+":
            item.atomic = True      # possessive: no backtracking into it
            self.i += 1
        elif self.i < len(s) and s[self.i] == "?":
            self.i += 1             # lazy: same worst case


def _ambiguous(alts: list[list[_Item]]) -> bool:
    """
    One iteration of a repeated group can match the same text two ways.

    The shape is a repeated atom `u` inside the group, where every other part
    the iteration requires could itself have been eaten by `u`: `(x+)*`,
    `(\\w+\\s?)*`, `(a[a-z]+)+`. A required separator `u` cannot match --
    `(-[a-z0-9]+)*`, `(\\d+\\.)*` -- pins every split, and is linear.
    """
    for alt in alts:
        for u in alt:
            if u.atomic or u.hi < 16:
                continue
            others = [it for it in alt if it is not u and it.lo > 0]
            if all(it.chars <= u.chars for it in others):
                return True
    # Alternatives that are single atoms and overlap: `(\s|.)*`, `(\w|\d)+`.
    singles = [alt[0] for alt in alts if len(alt) == 1 and not alt[0].group]
    return any(a.chars & b.chars for i, a in enumerate(singles) for b in singles[i + 1:]) and len(singles) == len(alts) > 1


def nested_quantifier(pattern: str) -> str | None:
    """The repeated group that can backtrack exponentially, or None."""
    try:
        tree = _RegexParser(pattern).parse()
    except (IndexError, ValueError):
        return None

    def walk(alts: list[list[_Item]]) -> str | None:
        for alt in alts:
            for it in alt:
                if not it.group:
                    continue
                if it.hi >= 16 and not it.atomic and _ambiguous(it.group):
                    return it.text
                inner = walk(it.group)
                if inner:
                    return inner
        return None

    return walk(tree)


# Where a regular expression is written, per language: (pattern, is_string_literal).
_REGEX_SOURCES: dict[str, list[tuple[re.Pattern[str], bool]]] = {
    "javascript": [
        (re.compile(r"(?:^|[=(,:;!&|?{}\[]|\breturn|\btypeof)\s*/(?P<re>(?![*/])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\[\n])+)/[dgimsuyv]*"), False),
        (re.compile(r"\bRegExp\s*\(\s*(?P<q>['\"])(?P<re>(?:\\.|(?!(?P=q)).)*)(?P=q)"), True),
    ],
    "java": [
        (re.compile(r"\bPattern\.compile\s*\(\s*\"(?P<re>(?:\\.|[^\"\\])*)\""), True),
        (re.compile(r"\.(?:matches|replaceAll|replaceFirst|split)\s*\(\s*\"(?P<re>(?:\\.|[^\"\\])*)\""), True),
    ],
    "csharp": [
        (re.compile(r"\bnew\s+Regex\s*\(\s*@\"(?P<re>(?:\"\"|[^\"])*)\""), False),
        (re.compile(r"\bnew\s+Regex\s*\(\s*\"(?P<re>(?:\\.|[^\"\\])*)\""), True),
        (re.compile(r"\bRegex\.(?:IsMatch|Match|Matches|Replace|Split)\s*\([^,]+,\s*@\"(?P<re>(?:\"\"|[^\"])*)\""), False),
    ],
    "php": [
        (re.compile(r"\bpreg_\w+\s*\(\s*'(?P<d>[^\w\s\\])(?P<re>(?:\\.|(?!(?P=d)).)*)(?P=d)[a-zA-Z]*'"), False),
        (re.compile(r"\bpreg_\w+\s*\(\s*\"(?P<d>[^\w\s\\])(?P<re>(?:\\.|(?!(?P=d)).)*)(?P=d)[a-zA-Z]*\""), False),
    ],
    "ruby": [
        (re.compile(r"(?:^|[=(,~;]|\bwhen|\bif|\bunless)\s*/(?P<re>(?![\s*])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\[\n])+)/[imxounse]*"), False),
        (re.compile(r"\bRegexp\.new\s*\(\s*['\"](?P<re>(?:\\.|[^'\"\\])*)['\"]"), True),
    ],
}


def _unescape_string(body: str) -> str:
    """A regex written as a string literal: `"\\\\d+"` is the regex `\\d+`."""
    return re.sub(r"\\\\", r"\\", body)


def redos(files: list[SourceFile], make: Callable[..., RawFinding]) -> list[RawFinding]:
    out: list[RawFinding] = []
    for src in files:
        sources = _REGEX_SOURCES.get(src.language)
        if not sources:
            continue
        for lineno, line in enumerate(src.lines, start=1):
            if len(line) > 2_000 or is_comment(line, src.language):
                continue
            for pattern, is_string in sources:
                for m in pattern.finditer(line):
                    body = m.group("re")
                    regex = _unescape_string(body) if is_string else body
                    group = nested_quantifier(regex)
                    if not group:
                        continue
                    out.append(make(
                        rule_id="VX-REDOS", title="Regular expression with exponential backtracking",
                        severity="medium", cwe=1333, rel=src.rel, line=lineno, evidence=line,
                        language=src.language,
                        description=(
                            f"`{group}` repeats a group that can match the same text in more than one "
                            "way. On an input that almost matches -- a long run of valid characters "
                            "followed by one invalid one -- the engine tries every way of splitting "
                            "the run, which doubles with each character. A few dozen characters "
                            "pin a CPU for minutes; in Node that stops the event loop for every "
                            "other request."
                        ),
                        fix=(
                            "Remove the nested repetition (`[a-z0-9_.+-]+` rather than "
                            "`([a-z0-9_.+-]+)*`) so each character can be matched only one way; "
                            "cap the input length before matching; or use a linear-time engine "
                            "(RE2, the `re2` npm package)."
                        ),
                    ))
                    break
    return out

