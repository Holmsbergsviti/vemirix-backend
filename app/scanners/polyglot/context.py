"""
What a line of code is built from: request input, string interpolation, or
neither.

Pattern rules alone cannot tell `fetch(url)` from `fetch(req.query.url)`, and
that difference is the finding. This module answers two questions per line,
using only the file the line is in:

- **tainted** -- does the line use a value that came from the request? Either
  a request source appears on the line, or a variable that was assigned from
  one (directly or through other variables) earlier in the file.
- **dynamic** -- does the line splice a non-constant expression into a string,
  by concatenation, interpolation or a format call?

Within a file it is flow-insensitive. A variable named `id` that is tainted in
one handler is treated as tainted in the next one too. That errs toward
reporting, and the eval corpus's trap cases are what keep it honest.

Across files and function calls, flow.py supplies two more facts per file:
helper functions that return request input (extra sources), and function
parameters that some caller passes request input into (seeds, scoped to the
function body). Both carry an origin so a finding can say where its input
came from.
"""
from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

# Request input, per language. Kept to the forms frameworks actually expose:
# Express/Koa/Lambda, net/http/Gin/Echo/mux, Servlet/Spring, Rails/Rack,
# PHP superglobals/Laravel, ASP.NET.
_SOURCES: dict[str, re.Pattern[str]] = {
    "javascript": re.compile(
        r"\breq(?:uest)?\.(?:body|query|params|headers|cookies|files?)\b"
        r"|\bctx\.(?:request\.body|query|params)\b"
        r"|\bevent\.(?:body|queryStringParameters|pathParameters)\b"
        r"|\b(?:window\.)?location\.(?:search|hash)\b"
        r"|\bdocument\.(?:URL|referrer|cookie)\b"
        r"|\bsearchParams\.get\("
    ),
    "go": re.compile(
        r"\br\.(?:URL\.Query\(\)|URL\.Path|FormValue\(|PostFormValue\(|Form\b|PostForm\b|Body\b|Header\.Get\()"
        r"|\b(?:c|ctx)\.(?:Query|DefaultQuery|Param|PostForm|DefaultPostForm|FormValue|QueryParam|GetHeader|Params)\("
        r"|\bmux\.Vars\("
    ),
    "java": re.compile(
        r"\b(?:request|req)\.(?:getParameter\w*|getHeader|getQueryString|getInputStream|getReader|getCookies|getPathInfo)\("
        r"|@(?:RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue)\b"
    ),
    "ruby": re.compile(
        r"\bparams\b(?:\[|\.(?:require|fetch|permit|dig|\[))"
        r"|\brequest\.(?:body|params|query_string|headers|raw_post)\b"
        r"|\bcookies\["
    ),
    "php": re.compile(
        # `$_FILES[...]['tmp_name']` is a path PHP chose, not the uploader.
        r"\$_(?:GET|POST|REQUEST|COOKIE|FILES(?!\s*\[[^\]]*\]\s*\[\s*['\"]tmp_name)|SERVER)\b"
        r"|\$request->(?:input|get|query|post|all|file|header)\("
        r"|\bphp://input\b"
    ),
    "csharp": re.compile(
        r"\bRequest\.(?:Query|Form|Headers|Cookies|Body|QueryString|Params)\b"
        r"|\[From(?:Query|Body|Route|Form|Header)\b"
    ),
}

# `name = expression`, per language. Group "lhs" is what gets assigned,
# group "rhs" what it is assigned from.
_ASSIGNMENT: dict[str, re.Pattern[str]] = {
    "javascript": re.compile(
        r"(?<![\w$.])(?:(?:const|let|var)\s+)?(?P<lhs>\{[^}]*\}|\[[^\]]*\]|[A-Za-z_$][\w$]*)"
        r"\s*(?::\s*[^=]+?)?=(?![=>])\s*(?P<rhs>.+)"
    ),
    "go": re.compile(
        r"(?<![\w.])(?:var\s+)?(?P<lhs>[A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)(?:\s+[\w.\[\]*]+)?\s*:?=(?!=)\s*(?P<rhs>.+)"
    ),
    "java": re.compile(r"(?<![\w.])(?P<lhs>[A-Za-z_]\w*)\s*\+?=(?!=)\s*(?P<rhs>.+)"),
    "csharp": re.compile(r"(?<![\w.])(?P<lhs>[A-Za-z_]\w*)\s*\+?=(?![=>])\s*(?P<rhs>.+)"),
    "ruby": re.compile(r"(?<![\w.])(?P<lhs>@{0,2}[A-Za-z_]\w*)\s*\+?=(?![=~>])\s*(?P<rhs>.+)"),
    "php": re.compile(r"(?P<lhs>\$[A-Za-z_]\w*)\s*\.?=(?![=>])\s*(?P<rhs>.+)"),
}

# Framework-bound parameters: the method signature itself says the value is
# request input, with no assignment to follow.
_BOUND_PARAMETER: dict[str, re.Pattern[str]] = {
    "java": re.compile(
        r"@(?:RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue)(?:\([^)]*\))?"
        r"\s+(?:final\s+)?[\w.<>\[\], ?]+?\s+(\w+)\s*[,)]"
    ),
    "csharp": re.compile(r"\[From(?:Query|Body|Route|Form|Header)[^\]]*\]\s*[\w.<>\[\]?]+\s+(\w+)\s*[,)]"),
}

# Spliced expressions, per language. Each pattern captures the expression
# being inserted into a string; a format call with a `%s`-style verb has no
# capturable argument and is treated as dynamic outright.
_CONCAT_AFTER = r"""["'`]\s*\+\s*(?P<expr>[A-Za-z_$][\w$.]*(?:\([^)]*\))?)"""
_CONCAT_BEFORE = r"""(?P<expr>[A-Za-z_$][\w$.]*(?:\[[^\]]*\])?)\s*\+\s*["'`]"""
_INTERPOLATION: dict[str, list[re.Pattern[str]]] = {
    "javascript": [re.compile(r"\$\{\s*(?P<expr>[^}]+)\}"), re.compile(_CONCAT_AFTER), re.compile(_CONCAT_BEFORE)],
    "go": [re.compile(_CONCAT_AFTER), re.compile(_CONCAT_BEFORE)],
    "java": [re.compile(_CONCAT_AFTER), re.compile(_CONCAT_BEFORE)],
    "csharp": [
        re.compile(r"\$@?\"[^\"]*\{(?P<expr>[^}:]+)"),
        re.compile(_CONCAT_AFTER), re.compile(_CONCAT_BEFORE),
    ],
    "ruby": [re.compile(r"#\{(?P<expr>[^}]+)\}"), re.compile(_CONCAT_AFTER), re.compile(_CONCAT_BEFORE)],
    "php": [
        re.compile(r"""["']\s*\.\s*(?P<expr>\$[\w\->\[\]'"]+)"""),
        re.compile(r"""(?P<expr>\$[\w\->\[\]'"]+?)\s*\.\s*["']"""),
    ],
}
_FORMAT_CALL: dict[str, re.Pattern[str]] = {
    "go": re.compile(r"\bfmt\.Sprintf\(\s*\"[^\"]*%[svq]"),
    "java": re.compile(r"\bString\.format\(\s*\"[^\"]*%s|\"[^\"]*%s[^\"]*\"\.formatted\("),
    "csharp": re.compile(r"\b[Ss]tring\.Format\(\s*\"[^\"]*\{0"),
    "ruby": re.compile(r"\"[^\"]*%s[^\"]*\"\s*%|\bformat\(\s*\"[^\"]*%s"),
    "php": re.compile(r"\bv?sprintf\(\s*['\"][^'\"]*%s"),
    "javascript": re.compile(r"\butil\.format\(\s*['\"][^'\"]*%s"),
}

# Assignments that take a request value in and return something else -- a
# query result, a response, a count. `rows = await db.query(sql, [id])` is not
# request input, and treating it as such would make every handler that echoes
# a database row look like reflected XSS.
_NO_PROPAGATION = re.compile(
    r"\b(?:await|yield)\b"
    r"|\.(?:query|queryRow|QueryRow|Query|QueryContext|execute|executeQuery|exec|Exec|ExecContext"
    r"|find\w*|fetch\w*|save|insert\w*|count\w*|send|json|where|first|all)\s*\((?!\s*\))"
    # Lookups: `user = users.GetUserById(userId)` is a record, not the id.
    r"|\.(?:[Gg]et[A-Z]\w*By\w*|[Ff]ind[A-Z]\w*|[Ll]oad[A-Z]?\w*|[Ll]ookup\w*|[Ss]ingle\w*|[Ff]irst\w*)\s*\("
)

# An expression made only of a constant name or a number is not dynamic in
# any way that matters: `"SELECT * FROM " + TABLE` is a fixed query. Neither
# is a lookup in a constant table, `ORDER BY ${SORTS[sort]}`: whatever the key,
# the text comes from the table (or is `undefined`, which is a syntax error,
# not an injection).
# Checks that reduce a value to a fixed shape: digits, an IP address, a
# fully anchored pattern. `if (is_numeric($octet[0]) && ...)` before
# `shell_exec('ping ' . $target)` is the classic safe form of a command that
# splices input, and treating it like raw input puts a false critical on code
# that was written correctly. The check is matched wherever it appears (an
# `if`, a guard clause, an assert): the scanner does not model branches, so
# a check on one path clears the name on every later line.
_ANCHORED = r"""(?:['"`]|/)\^[^'"`\n]*\$(?:['"`]|/)"""
_VALIDATORS: dict[str, list[re.Pattern[str]]] = {
    "php": [
        re.compile(r"\b(?:is_numeric|is_int|is_float|ctype_digit|ctype_alnum|ctype_alpha|ctype_xdigit)\s*\(\s*(?P<arg>\$\w+)"),
        re.compile(r"\bfilter_var\s*\(\s*(?P<arg>\$\w+)[^;]*FILTER_VALIDATE_"),
        re.compile(r"""\bpreg_match\s*\(\s*(['"])([/#~])\^[^'"\n]*\$\2[a-zA-Z]*\1\s*,\s*(?P<arg>\$\w+)"""),
        re.compile(r"\bin_array\s*\(\s*(?P<arg>\$\w+)\s*,[^;]*,\s*true\s*\)"),
    ],
    "javascript": [
        re.compile(r"/\^[^/\n]*\$/[a-z]*\.test\(\s*(?P<arg>[A-Za-z_$][\w$]*)\s*\)"),
        re.compile(r"\b(?:Number\.isInteger|Number\.isSafeInteger|net\.isIP|net\.isIPv4|net\.isIPv6|isUUID)\(\s*(?P<arg>[A-Za-z_$][\w$]*)\s*\)"),
        re.compile(r"\bvalidator\.is(?:IP|Int|Numeric|UUID|Alphanumeric|Email|Hexadecimal)\(\s*(?P<arg>[A-Za-z_$][\w$]*)"),
    ],
    "java": [
        re.compile(r"\b(?P<arg>[a-z_]\w*)\.matches\(\s*\"\^?[^\"\n]*\$?\"\s*\)"),
        re.compile(r"\bPattern\.matches\(\s*\"[^\"\n]*\"\s*,\s*(?P<arg>[a-z_]\w*)\s*\)"),
        re.compile(r"\bInetAddresses\.isInetAddress\(\s*(?P<arg>[a-z_]\w*)\s*\)"),
    ],
    "ruby": [
        re.compile(r"\b(?P<arg>[a-z_]\w*)\s*=~\s*/\\A[^/\n]*\\z/"),
        re.compile(r"\b(?P<arg>[a-z_]\w*)\.match\?\(\s*/\\A[^/\n]*\\z/"),
    ],
    "go": [
        re.compile(r"\.MatchString\(\s*(?P<arg>[a-z_]\w*)\s*\)"),
        re.compile(r"\bnet\.ParseIP\(\s*(?P<arg>[a-z_]\w*)\s*\)\s*[!=]=\s*nil"),
    ],
    "csharp": [
        re.compile(r"\bRegex\.IsMatch\(\s*(?P<arg>[a-z_]\w*)\s*,\s*@?\"\^[^\"\n]*\$\""),
        re.compile(r"\bIPAddress\.TryParse\(\s*(?P<arg>[a-z_]\w*)\s*,"),
    ],
}


def _validated_names(line: str, language: str) -> set[str]:
    out: set[str] = set()
    for pattern in _VALIDATORS.get(language, ()):
        out.update(m.group("arg") for m in pattern.finditer(line))
    return out


def _base_name(expr: str) -> str:
    """`$octet[0]` -> `$octet`; `user.id` stays as is (a property is not the name)."""
    m = re.match(r"\s*(\$?[A-Za-z_][\w$]*)\s*(?:\[[^\]]*\]\s*)*$", expr)
    return m.group(1) if m else expr.strip()


_CONSTANT_EXPR = re.compile(
    r"^(?:(?:this|self|static|Self)\s*(?:\.|::|->))?[A-Z][A-Z0-9_]*$|^\d+$"
    r"|^[A-Z][A-Z0-9_]*\[[^\[\]]+\]$"
)

# SQL fragments a query may splice safely, because the text is not the
# customer's:
#
# - a placeholder list, `ids.map(() => '?').join(', ')`,
#   `implode(',', array_fill(0, count($ids), '?'))`, `strings.Repeat("?,", n)`:
#   every literal in the expression is a placeholder or punctuation;
# - assignments over allow-listed names, `keys.map((k) => `${k} = ?`)`, where
#   `keys` was filtered through `.includes()` / `.has()` against a list the
#   service holds. The column names come from that list, the values go in as
#   bound parameters.
_STRING_LITERAL = re.compile(r"""(?P<q>["'`])(?P<body>(?:\\.|(?!(?P=q)).)*)(?P=q)""")
_PLACEHOLDER_TEXT = re.compile(r"""^[\s?,()$\d=:@%s]*$""")
_LIST_BUILDER = re.compile(
    r"\.map\s*\(|\.fill\s*\(|\bArray\s*\(|\.repeat\s*\(|\bRepeat\s*\(|\barray_fill\s*\(|\bnCopies\s*\("
    r"|\bEnumerable\.Repeat\s*\(|\.join\s*\(|\bimplode\s*\(|\bString\.join\s*\("
)
_ALLOW_LIST_FILTER = re.compile(
    r"\.filter\s*\(\s*\(?\s*(?P<p>[A-Za-z_$][\w$]*)\s*\)?\s*=>\s*[\w$.]+\.(?:includes|has|hasOwnProperty)\s*\(\s*(?P=p)\s*\)"
    r"|\.filter\s*\(\s*\(?\s*(?P<q>[A-Za-z_$][\w$]*)\s*\)?\s*=>\s*Object\.hasOwn\s*\(\s*[\w$.]+\s*,\s*(?P=q)\s*\)"
    r"|\barray_intersect(?:_key)?\s*\("
)
_MAP_TEMPLATE = re.compile(
    r"""\.map\s*\(\s*\(?\s*(?P<p>[A-Za-z_$][\w$]*)\s*\)?\s*=>\s*(?P<body>`[^`]*`|["'][^"']*["'](?:\s*\+\s*[\w$]+(?:\s*\+\s*["'][^"']*["'])?)?|[\w$]+\s*\+\s*["'][^"']*["'])\s*\)"""
)

_LINE_COMMENT: dict[str, tuple[str, ...]] = {
    "javascript": ("//", "/*", "*"),
    "go": ("//", "/*", "*"),
    "java": ("//", "/*", "*", "@SuppressWarnings"),
    "csharp": ("//", "/*", "*", "///"),
    "ruby": ("#",),
    "php": ("//", "/*", "*", "#"),
    "python": ("#",),
}


def is_comment(line: str, language: str) -> bool:
    stripped = line.lstrip()
    if language == "ruby" and stripped.startswith("#{"):
        return False
    return stripped.startswith(_LINE_COMMENT.get(language, ("//",)))


# Calls that reduce request input to something harmless for the sinks here:
# a bare file name, a number, an escaped string. A variable assigned from one
# of these is clean, which is what lets `name = filepath.Base(r.FormValue("f"))`
# pass where `name = r.FormValue("f")` does not.
_SANITIZER = re.compile(
    r"\b(?:path\.basename|basename|filepath\.Base|path\.Base|File\.basename|Path\.GetFileName"
    r"|FilenameUtils\.getName|getFileName|parseInt|parseFloat|Number|Integer\.parseInt|Long\.parseLong"
    r"|strconv\.Atoi|strconv\.Parse\w+|int\.Parse|long\.Parse|Guid\.Parse|UUID\.fromString|uuid\.Parse"
    r"|intval|floatval|encodeURIComponent|htmlspecialchars|htmlentities|escapeHtml|html\.EscapeString"
    r"|url\.QueryEscape|CGI\.escapeHTML|ERB::Util\.h|Integer|Float|urlencode|rawurlencode|absint"
    r"|esc_(?:url|attr|html|js|sql)|sanitize_(?:file_name|key|title|text_field|user)|wp_kses\w*)\s*\("
    r"|\(int\)|\.to_i\b|\.to_f\b"
)


def _names(lhs: str, language: str) -> list[str]:
    """Variable names bound by an assignment target, including destructuring."""
    lhs = lhs.strip()
    if lhs[:1] in "{[":
        names = []
        for part in lhs.strip("{}[] ").split(","):
            part = part.split("=", 1)[0]          # `{ id = 1 }` default
            part = part.split(":", 1)[-1]         # `{ id: userId }` alias
            part = part.strip().lstrip(".")       # `...rest`
            if re.fullmatch(r"[A-Za-z_$][\w$]*", part):
                names.append(part)
        return names
    if language == "go":
        # `resp, err := http.Get(u)`: only the first result carries the value.
        # Tainting `err` would make every error check in the file look tainted.
        lhs = lhs.split(",", 1)[0].strip()
    if not lhs or lhs == "_":
        return []
    # A capitalised name is a type, a constant or a property in every language
    # here except PHP: `Path = item.Path` in an initializer must not make every
    # later `Path.Combine(...)` look tainted.
    if language != "php" and lhs.lstrip("@")[:1].isupper():
        return []
    return [lhs]


def _compile(names: set[str], language: str) -> re.Pattern[str] | None:
    if not names:
        return None
    alternatives = "|".join(sorted((re.escape(n) for n in names), key=len, reverse=True))
    if language == "php":
        return re.compile(rf"(?:{alternatives})\b")
    # Not a property (`user.id`), not a key (`{ id: 1 }`), not inside quotes.
    return re.compile(rf"(?<![\w$.@:'\"])(?:{alternatives})\b(?!\s*:(?!:))")


@dataclass(frozen=True)
class Seed:
    """Parameters a caller elsewhere passes request input into."""

    start: int            # first line of the function (1-based)
    end: int              # last line of its body
    names: tuple[str, ...]
    origin: str           # where the input comes from, for the finding


# String literals with no interpolation, per language: their words are text,
# never variable references. Interpolating forms (JS backticks, Ruby and PHP
# double quotes, C# $"...") are matched too, so a quote inside one does not
# start a literal, but they are kept as they are.
_DQ = r'"(?:[^"\\\n]|\\.)*"'
_SQ = r"'(?:[^'\\\n]|\\.)*'"
_BT = r"`(?:[^`\\]|\\.)*`"
_LITERALS: dict[str, tuple[re.Pattern[str], str]] = {
    # (all literal forms, the opening characters of the ones that interpolate)
    "java": (re.compile(f"{_DQ}|{_SQ}"), ""),
    "go": (re.compile(f"{_DQ}|{_SQ}|`[^`]*`"), ""),
    "csharp": (re.compile(f"\\$@?{_DQ}|@?{_DQ}|{_SQ}"), "$"),
    "javascript": (re.compile(f"{_BT}|{_DQ}|{_SQ}"), "`"),
    "ruby": (re.compile(f"{_DQ}|{_SQ}"), '"'),
    "php": (re.compile(f"{_DQ}|{_SQ}"), '"'),
}


def _inert_literals_emptied(text: str, language: str) -> str:
    entry = _LITERALS.get(language)
    if entry is None or ('"' not in text and "'" not in text and "`" not in text):
        return text
    pattern, live = entry

    def empty(m: re.Match[str]) -> str:
        lit = m.group(0)
        if live and lit[0] in live:
            return lit
        quote = lit[-1]
        return lit[: len(lit) - len(lit.lstrip("@"))] + quote * 2

    return pattern.sub(empty, text)


_MAX_CONTINUATION = 8


def _is_literal(rhs: str, language: str) -> bool:
    """`"sqli"`, `0`, `nil`: a constant, with no variable in it."""
    rest = _inert_literals_emptied(rhs, language)
    rest = re.sub(r"\b(?:true|false|null|nil|None|True|False|undefined)\b", "", rest)
    return not re.search(r"[A-Za-z_$]", rest.replace('""', "").replace("''", ""))


def _indent(line: str) -> int:
    return len(line.expandtabs(4)) - len(line.expandtabs(4).lstrip())


def _continued(rhs: str, lines: list[str], lineno: int) -> str:
    """
    The whole right-hand side of an assignment that runs over several lines:
    `q := fmt.Sprintf(`SELECT ...` on one line and `..., uid)` four lines down
    is one value, and it carries `uid`.
    """
    depth = rhs.count("(") - rhs.count(")")
    if depth <= 0:
        return rhs
    parts = [rhs]
    for nxt in lines[lineno: lineno + _MAX_CONTINUATION]:
        parts.append(nxt)
        depth += nxt.count("(") - nxt.count(")")
        if depth <= 0:
            break
    return "\n".join(parts)


class FileContext:
    """
    Taint and interpolation facts for one source file.

    Taint is tracked top to bottom: each line sees the variables tainted by the
    lines above it, and an assignment from a clean value clears a name again.
    That is what keeps `name` in one handler from leaking into the next handler
    that happens to reuse the name for something sanitised.

    Seeded parameters, and anything assigned from them, live only inside the
    function they belong to: the caller vouches for that body and no further.
    """

    def __init__(
        self,
        language: str,
        lines: list[str],
        sources: dict[str, str] | None = None,
        seeds: list[Seed] | None = None,
    ) -> None:
        self.language = language
        self._source = _SOURCES[language]
        # Helpers defined elsewhere that hand back request input, by name.
        self._helpers = sources or {}
        self._helper_call = (
            re.compile(
                r"(?<![\w$])(?:" + "|".join(sorted(map(re.escape, self._helpers), key=len, reverse=True)) + r")\s*\("
            )
            if self._helpers else None
        )
        self._interp = _INTERPOLATION[language]
        self._format = _FORMAT_CALL.get(language)
        # Per line: the pattern for names tainted *before* that line runs, and
        # where each of those names got its input from (None: this file).
        self._before: list[re.Pattern[str] | None] = []
        self._origins_before: list[dict[str, str | None]] = []
        # Per line: names that passed a shape check (see _VALIDATORS) above it.
        self._validated_before: list[frozenset[str]] = []
        # name -> [(line, right-hand side)], in file order.
        self._assignments: dict[str, list[tuple[int, str]]] = {}
        self._collect(lines, sorted(seeds or [], key=lambda s: s.start))

    def _is_source(self, text: str) -> bool:
        return bool(self._source.search(text) or (self._helper_call and self._helper_call.search(text)))

    def _source_origin(self, text: str) -> str | None:
        if self._source.search(text) or not self._helper_call:
            return None
        m = self._helper_call.search(text)
        return self._helpers[m.group(0).rstrip("( \t")] if m else None

    def _collect(self, lines: list[str], seeds: list[Seed]) -> None:
        assign = _ASSIGNMENT[self.language]
        bound = _BOUND_PARAMETER.get(self.language)
        # name -> origin. `names` hold for the rest of the file; `scoped` names
        # came from a seed and expire with the function body (name -> end line).
        names: dict[str, str | None] = {}
        scoped: dict[str, tuple[int, str]] = {}
        # Indentation where each name took on input. A clean assignment written
        # deeper than that sits in a branch (`if term == "sqli" { term = "x" }`)
        # and does not clear the name for the code after the branch.
        depth_of: dict[str, int] = {}
        pattern: re.Pattern[str] | None = None
        origins: dict[str, str | None] = {}
        pending = list(seeds)

        validated: set[str] = set()
        for lineno, line in enumerate(lines, start=1):
            self._validated_before.append(frozenset(validated))
            changed = False
            for name in [n for n, (end, _) in scoped.items() if end < lineno]:
                del scoped[name]
                changed = True
            while pending and pending[0].start <= lineno:
                seed = pending.pop(0)
                body = next((x for x in lines[seed.start: seed.end] if x.strip()), "")
                for name in seed.names:
                    if name not in names:
                        scoped[name] = (seed.end, seed.origin)
                        depth_of[name] = _indent(body)
                        changed = True
            if changed:
                pattern, origins = self._snapshot(names, scoped)
            self._before.append(pattern)
            self._origins_before.append(origins)
            if is_comment(line, self.language):
                continue
            changed = False
            checked = _validated_names(line, self.language)
            if checked:
                validated |= checked
                for name in checked:
                    if name in names or name in scoped:
                        names.pop(name, None)
                        scoped.pop(name, None)
                        changed = True
            if bound:
                for name in bound.findall(line):
                    if name not in names:
                        names[name] = None
                        changed = True
            for m in assign.finditer(line):
                rhs = _continued(m.group("rhs"), lines, lineno)
                for name in _names(m.group("lhs"), self.language):
                    self._assignments.setdefault(name, []).append((lineno, rhs))
                hit = pattern.search(_inert_literals_emptied(rhs, self.language)) if pattern else None
                tainted = (
                    bool(self._is_source(rhs) or hit)
                    and not _NO_PROPAGATION.search(rhs)
                    and not _SANITIZER.search(rhs)
                )
                via = self._name_of(hit) if hit and not self._is_source(rhs) else None
                from_checked = not self._is_source(rhs) and self._only_checked(rhs, validated)
                for name in _names(m.group("lhs"), self.language):
                    if from_checked:
                        validated.add(name)
                    else:
                        validated.discard(name)
                    if tainted and via in scoped:
                        # Derived from a seeded parameter: same scope as it.
                        if name not in names and scoped.get(name) != scoped[via]:
                            scoped[name] = scoped[via]
                            depth_of.setdefault(name, _indent(line))
                            changed = True
                    elif tainted:
                        origin = origins.get(via) if via else self._source_origin(rhs)
                        if name not in names:
                            names[name] = origin
                            depth_of[name] = _indent(line)
                            changed = True
                    elif (
                        (name in names or name in scoped)
                        and _indent(line) > depth_of.get(name, 0)
                        and _is_literal(rhs, self.language)
                    ):
                        continue  # a default written in one branch only
                    elif name in names or name in scoped:
                        names.pop(name, None)
                        scoped.pop(name, None)
                        changed = True
            if changed:
                pattern, origins = self._snapshot(names, scoped)

    def _only_checked(self, rhs: str, validated: set[str]) -> bool:
        """Every variable on the right-hand side passed a shape check."""
        if not validated:
            return False
        if self.language == "php":
            used = set(re.findall(r"\$\w+", rhs))
            return bool(used) and used <= validated
        return rhs.strip().rstrip(";").strip() in validated

    def checked(self, expr: str, lineno: int) -> bool:
        """`expr` is a name that passed a shape check above `lineno`."""
        if not 0 < lineno <= len(self._validated_before):
            return False
        return _base_name(expr) in self._validated_before[lineno - 1]

    def _snapshot(
        self, names: dict[str, str | None], scoped: dict[str, tuple[int, str]]
    ) -> tuple[re.Pattern[str] | None, dict[str, str | None]]:
        origins = {n: o for n, (_, o) in scoped.items()}
        origins.update(names)
        return _compile(set(origins), self.language), origins

    def _name_of(self, match: re.Match[str]) -> str:
        return match.group(0)

    def tainted(self, text: str, lineno: int) -> bool:
        """`text` (a line, or one argument on it) uses request input."""
        if self._is_source(text):
            return True
        pattern = self._before[lineno - 1] if 0 < lineno <= len(self._before) else None
        return bool(pattern and pattern.search(self._without_targets(text)))

    def origin(self, text: str, lineno: int) -> str | None:
        """
        Where the request input in `text` comes from, when that is another
        function or file; None when it is read on this line or in this file.
        """
        if self._source.search(text):
            return None
        helper = self._source_origin(text)
        if helper:
            return helper
        if not 0 < lineno <= len(self._before) or not self._before[lineno - 1]:
            return None
        origins = self._origins_before[lineno - 1]
        found = None
        for m in self._before[lineno - 1].finditer(self._without_targets(text)):
            origin = origins.get(self._name_of(m))
            if origin is None:
                return None          # some input on the line is read right here
            found = found or origin
        return found

    def _without_targets(self, text: str) -> str:
        """
        Drop assignment targets. `out, err := exec.Command("git", ...)` reuses a
        name that held request input earlier; being overwritten is not a use.
        Words inside string literals that cannot interpolate are not uses either:
        `out.print("Enter a payee.")` does not print the variable `payee`.
        """
        spans = [m.span("lhs") for m in _ASSIGNMENT[self.language].finditer(text)]
        for start, end in reversed(spans):
            text = text[:start] + " " + text[end:]
        return _inert_literals_emptied(text, self.language)

    def assigned_from(self, name: str, lineno: int) -> tuple[int, str] | None:
        """The last assignment to `name` above `lineno`: (line, right-hand side)."""
        last = None
        for at, rhs in self._assignments.get(name, ()):
            if at >= lineno:
                break
            last = (at, rhs)
        return last

    def _sql_fragment(self, expr: str, lineno: int, depth: int = 0) -> bool:
        """`expr` names SQL text the service built from placeholders or an allow-list."""
        if depth > 3 or not re.fullmatch(r"\$?[A-Za-z_][\w$]*", expr):
            return False
        found = self.assigned_from(expr, lineno)
        if not found:
            return False
        at, rhs = found
        return _placeholder_list(rhs) or self._allow_listed_map(rhs, at, depth)

    def _allow_listed(self, name: str, lineno: int, depth: int) -> bool:
        """`name` holds only values that passed an allow-list (or constants)."""
        if _CONSTANT_EXPR.match(name):
            return True
        found = self.assigned_from(name, lineno)
        if not found or depth > 3:
            return False
        at, rhs = found
        if _ALLOW_LIST_FILTER.search(rhs):
            return True
        base = re.match(r"\s*([A-Za-z_$][\w$]*)\s*(?:\.(?:filter|slice|concat)\b|;|$)", rhs)
        return bool(base and base.group(1) != name and self._allow_listed(base.group(1), at, depth + 1))

    def _allow_listed_map(self, rhs: str, at: int, depth: int) -> bool:
        m = _MAP_TEMPLATE.search(rhs)
        if not m:
            return False
        body, param = m.group("body"), m.group("p")
        # The template may splice only the callback's own parameter...
        spliced = {e.strip() for e in re.findall(r"\$\{([^}]*)\}", body)}
        spliced |= set(re.findall(r"[A-Za-z_$][\w$]*", re.sub(_STRING_LITERAL, " ", body)))
        if spliced - {param}:
            return False
        # ... its fixed text may be placeholders only ...
        text = re.sub(r"\$\{[^}]*\}", "", body)
        literals = [lit.group("body") for lit in _STRING_LITERAL.finditer(text)] or [text.strip("`")]
        if not all(_PLACEHOLDER_TEXT.match(lit) for lit in literals):
            return False
        # ... and what it maps over must have passed an allow-list.
        target = re.match(r"\s*([A-Za-z_$][\w$]*)", rhs[: m.start()] or "")
        if target and rhs[: m.start()].strip() == target.group(1):
            return self._allow_listed(target.group(1), at, depth + 1)
        return bool(_ALLOW_LIST_FILTER.search(rhs[: m.start()]))

    def dynamic(self, line: str, values_only: bool = False, lineno: int | None = None) -> bool:
        """
        The line splices a non-constant expression into a string.

        With `values_only`, splices in SQL identifier position -- a table name
        after FROM, a backticked column, a `table.column` qualifier -- do not
        count. `"SELECT ID FROM $wpdb->posts WHERE ..."` names a table from the
        application's own config; the injection that matters is in values.
        """
        if self._format and self._format.search(line):
            return True
        for start, end, expr in self._splices(line):
            if _CONSTANT_EXPR.match(expr):
                continue
            if lineno is not None and self.checked(expr, lineno):
                continue
            if values_only and _identifier_position(line, start, end):
                continue
            if values_only and lineno is not None and self._sql_fragment(expr, lineno):
                continue
            return True
        return False

    def _splices(self, line: str) -> Iterator[tuple[int, int, str]]:
        """(start, end, expression) for each value spliced into a string."""
        for pattern in self._interp:
            for m in pattern.finditer(line):
                yield m.start("expr"), m.end("expr"), m.group("expr").strip()
        if self.language == "php":
            # PHP interpolates variables inside double-quoted strings only, so
            # the literal has to be found first; a regex from any `"` to the
            # next `$` also matches `"...", $param` -- the bound value.
            for lit in _PHP_DOUBLE_QUOTED.finditer(line):
                for m in _PHP_INTERPOLATED.finditer(lit.group(1)):
                    offset = lit.start(1)
                    yield offset + m.start(1), offset + m.end(1), m.group(1)


def _placeholder_list(rhs: str) -> bool:
    """`rhs` builds a list of bound-parameter placeholders and nothing else."""
    if not _LIST_BUILDER.search(rhs):
        return False
    literals = [m.group("body") for m in _STRING_LITERAL.finditer(rhs)]
    if not literals or not any("?" in lit or re.search(r"\$\d|%s|@p", lit) for lit in literals):
        return False
    return all(_PLACEHOLDER_TEXT.match(lit) and "${" not in lit for lit in literals)


_PHP_DOUBLE_QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"')
_PHP_INTERPOLATED = re.compile(r"(\$[A-Za-z_]\w*(?:->\w+|\[[^\]]*\])*)")

_BEFORE_IDENTIFIER = re.compile(
    r"""(?i)(?:\b(?:FROM|JOIN|INTO|UPDATE|TABLE|EXISTS)\s*\(?\s*[`"\[]?|`)\s*(?:["'`]\s*[+.]\s*)?[{$]*$"""
)
_AFTER_IDENTIFIER = re.compile(r"""^\}?[`"\]]?\.[A-Za-z_*]|^\}?`""")


def _identifier_position(line: str, start: int, end: int) -> bool:
    return bool(_BEFORE_IDENTIFIER.search(line[:start]) or _AFTER_IDENTIFIER.match(line[end:]))


# Tagged templates that turn every `${...}` into a bound parameter: Prisma's
# $queryRaw/$executeRaw and Prisma.sql, and the `sql` tag of postgres.js,
# slonik, drizzle and sql-template-strings. The untagged template, and
# $queryRawUnsafe(), splice text and stay findings.
_SAFE_SQL_TAG = re.compile(r"(?:\$queryRaw|\$executeRaw|\bPrisma\.sql|\bsql(?:\.\w+)?|\bSQL)\s*(?:<[^<>]*>)?\s*$")
# Inside a safe tag these still splice raw text.
_RAW_SQL_ESCAPE = re.compile(r"\b(?:Prisma\.raw|sql\.raw|sql\.unsafe|raw)\s*\(")


def parameterised_template_lines(lines: list[str]) -> set[int]:
    """
    1-based numbers of JavaScript lines that sit wholly inside safe tagged SQL
    templates -- every template literal touching the line is one -- and splice
    nothing raw into them.

    A small lexer, not a parser: it follows strings, comments and template
    literals (with their `${}` nesting) across lines, which is what a query
    written over five lines needs. Regex literals are not recognised; a stray
    backtick in one can only cost a skip, never add a finding.
    """
    safe: set[int] = set()
    stack: list[bool] = []          # open templates: is each one safe-tagged?
    braces: list[int] = []          # `{` depth inside each `${`
    state = "code"                  # code | sq | dq | line_comment | block_comment
    text_so_far = ""
    for lineno, line in enumerate(lines, start=1):
        touched: list[bool] = list(stack[-1:]) if stack and (not braces or braces[-1] < 0) else []
        i = 0
        if state == "line_comment":
            state = "code"
        while i < len(line):
            ch = line[i]
            nxt = line[i + 1] if i + 1 < len(line) else ""
            in_template_text = bool(stack) and (not braces or len(braces) < len(stack))
            if state == "block_comment":
                if ch == "*" and nxt == "/":
                    state, i = "code", i + 2
                    continue
            elif state in ("sq", "dq"):
                if ch == "\\":
                    i += 2
                    continue
                if (ch == "'" and state == "sq") or (ch == '"' and state == "dq"):
                    state = "code"
            elif in_template_text:
                if ch == "\\":
                    i += 2
                    continue
                if ch == "`":
                    stack.pop()
                elif ch == "$" and nxt == "{":
                    braces.append(0)
                    i += 2
                    continue
            else:  # code, possibly inside a ${...}
                if ch == "/" and nxt == "/":
                    state = "line_comment"
                    break
                if ch == "/" and nxt == "*":
                    state, i = "block_comment", i + 2
                    continue
                if ch == "'":
                    state = "sq"
                elif ch == '"':
                    state = "dq"
                elif ch == "`":
                    is_safe = bool(_SAFE_SQL_TAG.search(text_so_far + line[:i]))
                    stack.append(is_safe)
                    touched.append(is_safe)
                elif braces and ch == "{":
                    braces[-1] += 1
                elif braces and ch == "}":
                    if braces[-1] == 0:
                        braces.pop()
                    else:
                        braces[-1] -= 1
            i += 1
        if touched and all(touched) and not _RAW_SQL_ESCAPE.search(line):
            safe.add(lineno)
        # Only the tail matters for spotting a tag that ends one line.
        text_so_far = (text_so_far + line + "\n")[-200:]
    return safe
