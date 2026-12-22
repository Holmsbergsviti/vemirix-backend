"""
Request input followed across function calls and files.

context.py answers "is this value request input?" for one file. Real services
rarely read the request and use it on the same screen of code: a handler reads
`req.query.name` and calls `readUpload(name)` in `lib/files.ts`, which does the
`fs.readFile`. Each half looks fine on its own.

This module joins the halves, with the same regex-level parsing as the rest of
the polyglot scanner -- no parser, no type information -- and two facts:

- **seeds**: a function whose parameter some call site passes request input
  into. Inside that function's body the parameter counts as request input.
- **helpers**: a function that returns request input (`getParam(r, "id")`).
  A call to it counts as a request source wherever it is called.

Both are iterated to a fixed point, so handler -> service -> repository chains
are followed up to `_MAX_DEPTH` calls deep.

Precision rules, because a name is all there is to go on:

- A call resolves to a definition in the caller's own file first; then to the
  only definition of that name in the language (narrowed by arity, by the call's
  qualifier naming the file or Go package, or by the caller's directory). Two
  or more candidates left means no edge: guessing wrong reports a sink the
  input never reaches.
- Names that every codebase defines and every library also has (`get`, `send`,
  `find`, `handle`, ...) never resolve across files when called as methods: in
  `res.send(req.body)` the `send` is Express's, not the repository's.
- Sanitisers and lookups break an edge exactly as they break an assignment:
  `load(parseInt(req.query.id))` passes a number, `show(await db.find(id))` a
  record.
- Functions without a body (interfaces, abstract methods, declarations) are
  never targets, so an interface and its one implementation are not two
  candidates.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from app.scanners.polyglot.context import (
    _NO_PROPAGATION,
    _SANITIZER,
    FileContext,
    Seed,
    is_comment,
)

_MAX_DEPTH = 2           # call edges followed from where the request is read
_MAX_JOIN = 8            # lines a signature or call's arguments may span
_MAX_BODY = 1_500        # lines; past this the brace count has gone wrong
_MAX_HELPER = 12         # lines; a helper that returns request input is an accessor

_IDENT = r"[A-Za-z_$][\w$]*"

# Definition headers, each ending at the parameter list's opening parenthesis.
# `tail` is what has to follow the closing parenthesis for the match to be a
# definition rather than a call: `foo(a) {` is a method, `foo(a);` is not.
_ARROW_TAIL = re.compile(r"^\s*(?::\s*[^=;{]+?)?\s*=>")
_BLOCK_TAIL = re.compile(r"^\s*(?::\s*[^{;=]+?)?\s*\{")


@dataclass(frozen=True)
class _Header:
    pattern: re.Pattern[str]
    tail: re.Pattern[str] | None = None   # None: anything may follow
    method: bool = False                  # a class member: called on an object, never bare


_HEADERS: dict[str, tuple[_Header, ...]] = {
    "javascript": (
        _Header(re.compile(rf"\bfunction\b\s*\*?\s*(?P<name>{_IDENT})\s*(?:<[^>()]*>)?\s*\(")),
        _Header(re.compile(
            rf"\b(?:const|let|var)\s+(?P<name>{_IDENT})\s*(?::[^=]+)?=\s*(?:async\s+)?"
            rf"(?P<kw>function\b\s*\*?\s*(?:{_IDENT})?\s*)?(?:<[^>()]*>)?\("
        ), _ARROW_TAIL),
        _Header(re.compile(
            rf"\b(?:module\.)?exports\.(?P<name>{_IDENT})\s*=\s*(?:async\s+)?"
            rf"(?P<kw>function\b\s*(?:{_IDENT})?\s*)?\("
        ), _ARROW_TAIL),
        _Header(re.compile(
            rf"^\s*(?P<name>{_IDENT})\s*:\s*(?:async\s+)?(?P<kw>function\b\s*(?:{_IDENT})?\s*)?\("
        ), _ARROW_TAIL, method=True),
        _Header(re.compile(
            r"^\s*(?:(?:public|private|protected|static|async|readonly|override|export|default)\s+)*"
            rf"\*?(?P<name>{_IDENT})\s*(?:<[^>()]*>)?\s*\("
        ), _BLOCK_TAIL, method=True),
    ),
    "go": (
        _Header(re.compile(r"^\s*func\s*(?P<recv>\([^)]*\)\s*)?(?P<name>[A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*\(")),
    ),
    "java": (
        _Header(re.compile(
            r"^\s*(?:@\w+(?:\([^)]*\))?\s+)*"
            r"(?:(?:public|private|protected|static|final|synchronized|abstract|native|default)\s+)*"
            r"(?:<[^>]+>\s+)?[\w.<>\[\]?, ]+?\s+(?P<name>[a-z_]\w*)\s*\("
        ), re.compile(r"^\s*(?:throws\s+[\w., ]+)?\s*(?:\{|$)"), method=True),
    ),
    "csharp": (
        _Header(re.compile(
            r"^\s*(?:\[[^\]]*\]\s*)*"
            r"(?:(?:public|private|protected|internal|static|virtual|override|async|sealed|abstract|extern"
            r"|unsafe|new|partial)\s+)*"
            r"[\w.<>\[\]?,]+(?:<[^()]*>)?\??\s+(?P<name>[A-Za-z_]\w*)\s*(?:<[^>()]*>)?\s*\("
        ), re.compile(r"^\s*(?:where\s+[^{;]+)?\s*(?:\{|=>|$)"), method=True),
    ),
    "php": (
        _Header(re.compile(r"\bfunction\s+&?(?P<name>[A-Za-z_]\w*)\s*\(")),
    ),
    "ruby": (
        _Header(re.compile(r"^\s*def\s+(?:self\.)?(?P<name>[a-z_]\w*[?!]?)\s*\(")),
    ),
}
# Ruby also allows `def name arg1, arg2` and `def name` with no list at all.
_RUBY_BARE_DEF = re.compile(r"^(?P<indent>\s*)def\s+(?:self\.)?(?P<name>[a-z_]\w*[?!]?)(?P<params>[^(#\n]*)$")

_KEYWORDS = frozenset({
    "if", "for", "while", "switch", "catch", "return", "function", "typeof", "new", "sizeof", "elseif",
    "foreach", "using", "lock", "nameof", "super", "require", "import", "func", "def", "with", "do",
    "else", "try", "case", "await", "yield", "throw", "delete", "void", "in", "of", "fixed", "checked",
    "unchecked", "default", "base", "this", "self", "constructor", "synchronized", "assert", "echo",
    "print", "isset", "empty", "unset", "list", "array", "exit", "die", "include", "require_once",
    "include_once", "go", "defer", "make", "len", "cap", "append", "panic", "lambda", "proc",
})

# Method names so common that, called on an object, they are far more likely a
# library's than the repository's one definition of them.
_GENERIC = frozenset(n.lower() for n in """
    get set has add put post patch delete remove push pop shift send write read log info warn error debug
    trace then catch finally map filter reduce foreach find findone findall findby findbyid query exec
    execute run call apply bind tostring valueof equals hashcode parse format render json emit on off once
    use handle process update create save load init open close start stop next resolve reject append join
    split replace trim include includes contains test match from of build make clear reset sort keys
    values entries count size length insert select where order limit fetch request response redirect
    validate check verify encode decode serialize deserialize print println printf sprintf scan write_line
    writeline readline dispatch invoke perform do go show index store edit destroy new list item items
    value data body text html string number int bool parseint tojson to_s to_json to_h to_a
""".split())

_CALL = re.compile(
    r"(?:(?P<new>\bnew\s+)|(?P<qual>[A-Za-z_$][\w$]*)\s*(?:\?\.|\.|::|->)\s*|(?<![\w$.>:]))"
    r"(?P<name>[A-Za-z_]\w*[?!]?)\s*\("
)
_SELF = frozenset({"this", "self", "$this", "static", "parent", "base", "super", "Self"})
_RETURN = re.compile(r"\breturn\b\s+(?P<expr>[^;]+)")


@dataclass
class FunctionDef:
    name: str
    file: str
    line: int
    end: int
    params: list[tuple[str, ...]]  # names each positional parameter binds
    variadic: bool = False
    arrow_expr: str | None = None   # `(req) => req.query.id`: the returned expression
    types: list[str | None] = field(default_factory=list)  # declared type per parameter, if any
    method: bool = False             # only reachable as `obj.name(...)` from another file

    def can_carry_text(self, pos: int, language: str) -> bool:
        """
        The parameter's declared type can hold a customer-supplied string. A
        `Guid id` or `int page` cannot be a path or a URL whatever the caller
        passes, and in typed code most parameters say so.
        """
        typ = self.types[pos] if pos < len(self.types) else None
        pattern = _TEXT_TYPES.get(language)
        return typ is None or pattern is None or bool(pattern.match(typ))


@dataclass
class CallSite:
    name: str
    qualifier: str | None
    line: int
    args: list[str]


@dataclass
class SourceFile:
    rel: str
    language: str
    lines: list[str]
    defs: list[FunctionDef] = field(default_factory=list)
    calls: list[CallSite] = field(default_factory=list)


# ── Parsing ────────────────────────────────────────────────────────────────

def _balanced(text: str, open_at: int) -> int | None:
    """Index of the parenthesis closing the one at `open_at`, skipping strings."""
    depth = 0
    quote = None
    i = open_at
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\":
                i += 2
                continue
            if c == quote:
                quote = None
        elif c in "\"'`":
            quote = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return i if c == ")" else None
        i += 1
    return None


def _split_args(text: str) -> list[str]:
    """Top-level comma-separated pieces of an argument or parameter list."""
    parts, depth, quote, start = [], 0, None, 0
    i = 0
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = None
        elif c in "\"'`":
            quote = c
        elif c in "([{<" and not (c == "<" and text[i + 1:i + 2] in ("=", " ")):
            depth += 1
        elif c in ")]}>" and depth > 0 and not (c == ">" and text[i - 1:i] in ("=", "-")):
            depth -= 1
        elif c == "," and depth == 0:
            parts.append(text[start:i])
            start = i + 1
        i += 1
    parts.append(text[start:])
    return [p.strip() for p in parts if p.strip()]


# Declared types that can carry request text, per typed language. Anything else
# -- numbers, ids, enums, the application's own classes -- does not get seeded.
# The application's own DTOs are the cost: `save(UserDto dto)` is not followed.
_TEXT_TYPES: dict[str, re.Pattern[str]] = {
    "csharp": re.compile(
        r"^(?:string|object|dynamic|Stream|JsonElement|JObject|JToken|IFormFile|Uri)\??(?:\[\])?$"
        r"|^(?:I?(?:Enumerable|List|ReadOnlyList|Collection|ReadOnlyCollection|Set)|HashSet"
        r"|I?(?:ReadOnly)?Dictionary)<\s*string"
    ),
    "java": re.compile(
        r"^(?:String|Object|CharSequence|InputStream|Reader|byte\[\]|URL|URI|MultipartFile|JsonNode|Part)"
        r"(?:\[\]|\.\.\.)?$|^(?:List|Collection|Set|Iterable|Map|Optional)<\s*String"
    ),
    "go": re.compile(
        r"^(?:\.\.\.)?(?:string|\[\]string|\[\]byte|any|interface\{\}|io\.Reader|io\.ReadCloser"
        r"|url\.Values|\*?url\.URL|json\.RawMessage|map\[string\]\S+)$"
    ),
}

_ANNOTATION = re.compile(r"@\w+(?:\.\w+)*(?:\([^)]*\))?|\[[^\]]*\]")
_NAME_RE = re.compile(r"[A-Za-z_$][\w$]*")


def _param_names(piece: str, language: str) -> tuple[str, ...]:
    piece = piece.strip()
    if language == "php":
        m = re.search(r"\$[A-Za-z_]\w*", piece)
        return (m.group(0),) if m else ()
    if language == "javascript":
        piece = re.sub(r"^(?:\.\.\.|(?:public|private|protected|readonly|override)\s+)+", "", piece)
        if piece[:1] in "{[":
            close = {"{": "}", "[": "]"}[piece[0]]
            inner = piece[1:piece.find(close)] if close in piece else piece[1:]
            out = []
            for part in _split_args(inner):
                part = part.split("=", 1)[0].split(":", 1)[-1].strip().lstrip(".")
                if _NAME_RE.fullmatch(part):
                    out.append(part)
            return tuple(out)
        m = _NAME_RE.match(piece)
        return (m.group(0),) if m else ()
    if language == "go":
        m = _NAME_RE.match(piece)
        return (m.group(0),) if m else ()
    if language == "ruby":
        piece = piece.lstrip("*&").split("=", 1)[0].strip().rstrip(":")
        m = _NAME_RE.match(piece)
        return (m.group(0),) if m else ()
    # Java, C#: the last identifier before any default value.
    piece = _ANNOTATION.sub(" ", piece).split("=", 1)[0]
    names = _NAME_RE.findall(re.sub(r"<[^<>]*>", " ", piece))
    names = [n for n in names if n not in ("final", "this", "ref", "out", "in", "params", "scoped")]
    return (names[-1],) if len(names) >= 2 else ()


def _param_types(pieces: list[str], language: str) -> list[str | None]:
    """Declared type of each parameter, where the language writes one."""
    if language in ("java", "csharp"):
        out: list[str | None] = []
        for piece in pieces:
            piece = _ANNOTATION.sub(" ", piece).split("=", 1)[0]
            piece = re.sub(r"\b(?:final|this|ref|out|in|params|scoped)\s+", "", piece).strip()
            m = re.match(r"^(?P<type>.+?)\s+[A-Za-z_]\w*$", piece)
            out.append(re.sub(r"\s+", "", m.group("type")) if m else None)
        return out
    if language == "go":
        # `a, b string`: a name with no type takes the next one's.
        types: list[str | None] = []
        following: str | None = None
        for piece in reversed(pieces):
            parts = piece.split(None, 1)
            if len(parts) == 2:
                following = re.sub(r"\s+", "", parts[1])
            types.append(following)
        return list(reversed(types))
    return [None] * len(pieces)


def _strip_code(line: str) -> str:
    """The line without string literals and trailing comments, for brace counting."""
    line = re.sub(r'"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'|`[^`]*`', '""', line)
    return re.split(r"//|(?<!\$)#(?!\{)", line, maxsplit=1)[0] if "//" in line or "#" in line else line


def _body_end(lines: list[str], start: int, col: int) -> int | None:
    """Last line (0-based) of the brace block opening at lines[start][col:]."""
    depth = 0
    opened = False
    for i in range(start, min(len(lines), start + _MAX_BODY)):
        code = _strip_code(lines[i][col:] if i == start else lines[i])
        for c in code:
            if c == "{":
                depth += 1
                opened = True
            elif c == "}":
                depth -= 1
                if opened and depth == 0:
                    return i
        if not opened and i > start and code.strip().endswith(";"):
            return None       # a declaration with no body
    return None


def _ruby_end(lines: list[str], start: int, indent: str) -> int | None:
    for i in range(start + 1, min(len(lines), start + _MAX_BODY)):
        line = lines[i]
        if line.strip() == "end" and line[: len(line) - len(line.lstrip())] == indent:
            return i
    return None


def _joined(lines: list[str], i: int) -> str:
    return "\n".join(lines[i:i + _MAX_JOIN])


def _line_of(lines: list[str], start: int, offset: int) -> int:
    """0-based line in which character `offset` of `_joined(lines, start)` falls."""
    i = start
    while i < len(lines) and offset > len(lines[i]):
        offset -= len(lines[i]) + 1
        i += 1
    return i


def parse(rel: str, language: str, lines: list[str]) -> SourceFile:
    """A file's function definitions. Its calls are read by analyse()."""
    src = SourceFile(rel, language, lines)
    for i, line in enumerate(lines):
        if is_comment(line, language) or "(" not in line and not line.lstrip().startswith("def "):
            continue
        fn = _parse_def(lines, i, language, rel)
        if fn is not None:
            src.defs.append(fn)
    return src


def _read_calls(src: SourceFile, defined: frozenset[str]) -> None:
    """Calls to anything the repository defines; nothing else can resolve."""
    def_lines = {fn.line - 1 for fn in src.defs}
    for i, line in enumerate(src.lines):
        if i in def_lines or "(" not in line or is_comment(line, src.language):
            continue
        src.calls.extend(_parse_calls(src.lines, i, defined))


def _parse_def(lines: list[str], i: int, language: str, rel: str) -> FunctionDef | None:
    fn = _parse_def_at(lines, i, language, rel)
    if fn is not None and language == "php":
        # Top-level functions start at column 0; methods are indented in a class.
        fn.method = lines[i][:1] in (" ", "\t") or bool(re.match(r"\s*(?:public|private|protected|static|abstract|final)\b", lines[i]))
    return fn


def _parse_def_at(lines: list[str], i: int, language: str, rel: str) -> FunctionDef | None:
    line = lines[i]
    if language == "ruby" and (bare := _RUBY_BARE_DEF.match(line)):
        params = [_param_names(p, language) for p in _split_args(bare.group("params"))]
        end = _ruby_end(lines, i, bare.group("indent"))
        if end is None:
            return None
        return FunctionDef(bare.group("name"), rel, i + 1, end + 1, params)
    for header in _HEADERS[language]:
        m = header.pattern.search(line)
        if not m or m.group("name") in _KEYWORDS:
            continue
        text = _joined(lines, i)
        open_at = m.end() - 1
        close = _balanced(text, open_at)
        if close is None:
            continue
        tail = text[close + 1:]
        is_function_kw = "kw" in m.groupdict() and m.group("kw")
        method = header.method or bool(m.groupdict().get("recv"))
        if header.tail and not is_function_kw and not header.tail.match(tail):
            continue
        pieces = _split_args(text[open_at + 1:close])
        params = [_param_names(p, language) for p in pieces]
        types = _param_types(pieces, language)
        variadic = any(p.lstrip().startswith(("...", "*")) or "..." in p or "params " in p for p in pieces)
        close_line = _line_of(lines, i, close)
        if language == "ruby":
            indent = line[: len(line) - len(line.lstrip())]
            end = _ruby_end(lines, close_line, indent)
            if end is None:
                return None
            return FunctionDef(m.group("name"), rel, i + 1, end + 1, params, variadic, method=method)
        arrow = re.match(r"\s*(?::\s*[^=;{]+?)?\s*=>\s*(?P<expr>.*)", tail)
        if arrow and not arrow.group("expr").startswith("{"):
            # Expression body: `(req) => req.query.id` or C#'s `=> expr;`.
            expr = arrow.group("expr").split("\n", 1)[0]
            return FunctionDef(m.group("name"), rel, i + 1, close_line + 1, params, variadic, expr, types, method)
        col_text = lines[close_line]
        col = len(col_text) - len(text[close + 1:].split("\n", 1)[0]) if close_line > i else close + 1
        end = _body_end(lines, close_line, max(col, 0))
        if end is None:
            return None
        return FunctionDef(m.group("name"), rel, i + 1, end + 1, params, variadic, types=types, method=method)
    return None


def _parse_calls(lines: list[str], i: int, defined: frozenset[str]) -> list[CallSite]:
    line = lines[i]
    text = None
    out = []
    for m in _CALL.finditer(line):
        name = m.group("name")
        if m.group("new") or name not in defined or name in _KEYWORDS:
            continue
        if text is None:
            text = _joined(lines, i) if line.count("(") > line.count(")") else line
        open_at = m.end() - 1
        close = _balanced(text, open_at)
        if close is None:
            continue
        args = _split_args(text[open_at + 1:close])
        if args:
            out.append(CallSite(name, m.group("qual"), i + 1, args))
    return out


# ── Resolution ─────────────────────────────────────────────────────────────

def _accepts(fn: FunctionDef, nargs: int) -> bool:
    return fn.variadic or nargs <= len(fn.params)


class CallGraph:
    """Definitions by name, per language, and how a call site resolves."""

    def __init__(self, files: list[SourceFile]) -> None:
        self.by_name: dict[tuple[str, str], list[tuple[SourceFile, FunctionDef]]] = {}
        for src in files:
            for fn in src.defs:
                self.by_name.setdefault((src.language, fn.name), []).append((src, fn))

    def resolve(self, src: SourceFile, call: CallSite) -> tuple[SourceFile, FunctionDef] | None:
        candidates = self.by_name.get((src.language, call.name))
        if not candidates:
            return None
        nargs = len(call.args)
        qual = call.qualifier
        local = [(s, f) for s, f in candidates if s is src and _accepts(f, nargs)]
        if local and (qual is None or qual in _SELF):
            return local[0] if len(local) == 1 else None
        if qual and call.name.lower() in _GENERIC and qual not in _SELF:
            return None
        fits = [(s, f) for s, f in candidates if _accepts(f, nargs)]
        if qual is None:
            # A bare call reaches a function, not another file's class member.
            # Java and C# have no free functions, so a bare call stays in its file.
            if src.language in ("java", "csharp"):
                return None
            fits = [(s, f) for s, f in fits if not f.method]
        if src.language == "go":
            here = str(PurePosixPath(src.rel).parent)
            if qual is None:
                fits = [(s, f) for s, f in fits if str(PurePosixPath(s.rel).parent) == here]
            else:
                pkg = [(s, f) for s, f in fits if PurePosixPath(s.rel).parent.name == qual]
                fits = pkg or fits
        elif qual and qual not in _SELF and len(fits) > 1:
            named = [(s, f) for s, f in fits if _stem(s.rel) == qual.lower().lstrip("$_")]
            fits = named or fits
        if len(fits) > 1 and qual is None:
            here = PurePosixPath(src.rel).parent
            near = [(s, f) for s, f in fits if PurePosixPath(s.rel).parent == here]
            fits = near or fits
        return fits[0] if len(fits) == 1 else None


def _stem(rel: str) -> str:
    return PurePosixPath(rel).name.split(".", 1)[0].lower().replace("_", "").replace("-", "")


# ── Fixed point ────────────────────────────────────────────────────────────

_HOP = "passed into "


def _where(rel: str, line: int) -> str:
    return f"{rel}:{line}"


def _arg_carries_input(ctx: FileContext, arg: str, line: int) -> bool:
    return ctx.tainted(arg, line) and not _SANITIZER.search(arg) and not _NO_PROPAGATION.search(arg)


@dataclass
class FileFlow:
    """What other files contribute to one file's taint picture."""

    sources: dict[str, str] = field(default_factory=dict)
    seeds: dict[tuple[int, int], Seed] = field(default_factory=dict)
    _cached: tuple[object, FileContext] | None = None

    def context(self, src: SourceFile) -> FileContext:
        # Built once per state: the fixed point and the final scan mostly ask
        # for a file whose sources and seeds have not changed since last time.
        key = (tuple(self.sources.items()), tuple(self.seeds))
        if self._cached is None or self._cached[0] != key:
            self._cached = (key, FileContext(src.language, src.lines, self.sources, list(self.seeds.values())))
        return self._cached[1]


def analyse(files: list[SourceFile]) -> dict[str, FileFlow]:
    """Per file (by relative path): helper sources and seeded parameters."""
    for language in {src.language for src in files}:
        defined = frozenset(fn.name for src in files if src.language == language for fn in src.defs)
        for src in files:
            if src.language == language:
                src.calls = []
                _read_calls(src, defined)
    graph = CallGraph(files)
    flows = {src.rel: FileFlow() for src in files}
    by_rel = {src.rel: src for src in files}

    # Calls each file makes, resolved once.
    edges: dict[str, list[tuple[CallSite, SourceFile, FunctionDef]]] = {}
    for src in files:
        resolved = ((call, graph.resolve(src, call)) for call in src.calls)
        edges[src.rel] = [(call, *target) for call, target in resolved if target is not None]

    # 1. Helpers that return request input. Seeded parameters do not count
    #    here: `return name.trim()` returns input only to the callers that
    #    passed input in, and those already see it on their own line.
    helpers: dict[tuple[str, int], str] = {}   # (file, def line) -> origin

    def refresh_sources(src: SourceFile) -> bool:
        found = {
            call.name: helpers[(target.rel, fn.line)]
            for call, target, fn in edges[src.rel]
            if (target.rel, fn.line) in helpers
        }
        changed = found != flows[src.rel].sources
        flows[src.rel].sources = found
        return changed

    dirty = [src for src in files if src.defs]
    for _ in range(_MAX_DEPTH):
        new = False
        for src in dirty:
            ctx = flows[src.rel].context(src)
            for fn in src.defs:
                key = (src.rel, fn.line)
                if key not in helpers and _returns_input(ctx, src, fn):
                    helpers[key] = f"`{fn.name}()` at {_where(src.rel, fn.line)} returns request input"
                    new = True
        if not new:
            break
        dirty = [src for src in files if refresh_sources(src) and src.defs]

    # 2. Parameters that receive request input, followed callee by callee.
    dirty = [src for src in files if edges[src.rel]]
    for _ in range(_MAX_DEPTH):
        touched: set[str] = set()
        for src in dirty:
            if not edges[src.rel]:
                continue
            ctx = flows[src.rel].context(src)
            for call, target, fn in edges[src.rel]:
                for pos, arg in enumerate(call.args[: len(fn.params)]):
                    seed_key = (fn.line, pos)
                    if not fn.params[pos] or seed_key in flows[target.rel].seeds:
                        continue
                    if not fn.can_carry_text(pos, target.language) and not _bound_request_object(src, call.line, arg):
                        continue
                    if not _arg_carries_input(ctx, arg, call.line):
                        continue
                    origin = f"{_HOP}`{fn.name}()` from {_where(src.rel, call.line)}"
                    upstream = ctx.origin(arg, call.line)
                    if upstream and upstream.count(_HOP) >= _MAX_DEPTH:
                        continue
                    if upstream:
                        origin += f"; there, {upstream}"
                    flows[target.rel].seeds[seed_key] = Seed(fn.line, fn.end, fn.params[pos], origin)
                    touched.add(target.rel)
        if not touched:
            break
        dirty = [by_rel[r] for r in sorted(touched)]
    return flows


# A controller parameter the framework fills from the request body or query:
# `@RequestBody WebsiteTestRequest request`, `[FromBody] UserDto dto`. Its type
# is the application's own class, but every string field in it is input.
# Path and query bindings stay with the declared-type rule: `@PathVariable long
# id` is a number whatever the request says.
_REQUEST_BINDING = r"(?:@(?:RequestBody|ModelAttribute)\b|\[(?:FromBody|FromForm)\])"


def _bound_request_object(src: SourceFile, line: int, arg: str) -> bool:
    if src.language not in ("java", "csharp") or not re.fullmatch(r"[A-Za-z_]\w*", arg.strip()):
        return False
    fn = next((f for f in src.defs if f.line <= line <= f.end), None)
    if fn is None:
        return False
    header = " ".join(src.lines[max(0, fn.line - 1): min(fn.end, fn.line + 4)])
    return bool(re.search(rf"{_REQUEST_BINDING}(?:\s*\([^)]*\))?\s+(?:final\s+)?[\w.<>\[\]?]+\s+{re.escape(arg.strip())}\b", header))


def _returns_input(ctx: FileContext, src: SourceFile, fn: FunctionDef) -> bool:
    """
    `fn` is an accessor for request input: short, and returns it. A long
    function that reads the request and returns something computed from it --
    an id it just inserted, a rendered page -- is not a source of input.
    """
    if fn.arrow_expr is not None:
        return _arg_carries_input(ctx, fn.arrow_expr, fn.line)
    if fn.end - fn.line > _MAX_HELPER:
        return False
    for lineno in range(fn.line, fn.end + 1):
        line = src.lines[lineno - 1]
        m = _RETURN.search(line)
        if not m or is_comment(line, src.language):
            continue
        expr = m.group("expr")
        if src.language == "go":
            expr = (_split_args(expr) or [expr])[0]
        if _arg_carries_input(ctx, expr, lineno):
            return True
    return False
