"""
Run the polyglot rules over a repository.

Same exclusion policy as the Bandit scanner: the repository's ignore rules,
plus test code and migrations, because a finding in a test's own code is about
code that never ships. Language-specific test conventions are honoured too
(`*_test.go`, `*.spec.ts`, `UserTest.java`, `spec/`), or a Go repository's
tests would dominate its report.
"""
from __future__ import annotations

import re
from pathlib import Path

from app.scanners.base import RawFinding, ScannerBase
from app.scanners.polyglot import authn, jsp, redirects, spring, structure
from app.scanners.polyglot.context import FileContext, is_comment, parameterised_template_lines
from app.scanners.polyglot.flow import SourceFile, _balanced, _split_args, analyse, parse
from app.scanners.polyglot.rules import RULES, Rule
from app.scanners.python.secrets import _TEST_FILENAME

_EXTENSIONS: dict[str, str] = {
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "javascript", ".tsx": "javascript", ".mts": "javascript", ".cts": "javascript",
    ".go": "go",
    ".java": "java", ".jsp": "java", ".jspf": "java",
    ".rb": "ruby", ".rake": "ruby", ".erb": "ruby",
    ".php": "php",
    ".cs": "csharp", ".cshtml": "csharp", ".razor": "csharp",
}

# Human names, in the order they are listed to users.
SUPPORTED_LANGUAGES: dict[str, str] = {
    "javascript": "JavaScript / TypeScript",
    "go": "Go",
    "java": "Java",
    "ruby": "Ruby",
    "php": "PHP",
    "csharp": "C#",
}

_EXCLUDED_SEGMENTS = {
    "test", "tests", "__tests__", "spec", "specs", "testdata", "__mocks__",
    "e2e", "cypress", "migrations", "migrate", "post_migrate",
}

# Bundles and declaration files are not code anyone edits by hand.
_GENERATED_NAME = re.compile(r"\.min\.[cm]?js$|\.bundle\.js$|\.d\.[cm]?ts$|-lock\.|\.map$")

_MAX_FILE_BYTES = 1_000_000
_MAX_LINE_CHARS = 2_000   # longer than this is minified or data, not code
_EVIDENCE_CHARS = 300
_SAME_ISSUE_SPAN = 3      # lines within which one taint rule's hits are one issue

# SSRF needs the customer to choose *where* the request goes. A URL whose
# scheme and host are written into the code -- `https://api.telegram.org/bot${token}`
# -- sends customer input only into the path, and the host cannot change. The
# literal (or a constant holding one) must reach a `/` after the host: without
# it, `${BASE}${input}` could still become `https://api.telegram.org@evil.test`.
_URL_CONSTANT = re.compile(
    r"""(?:\b(?:const|let|var|final|static|val)\s+(?:[\w<>\[\]]+\s+)?)?\b(?P<name>[A-Za-z_$][\w$]*)\s*(?::\s*\w+\s*)?:?=\s*"""
    r"""(?P<q>["'`])(?P<url>https?://[^"'`$/\s{}]+(?:/[^"'`$\s{}]*)?)(?P=q)"""
)
_FIXED_HOST_LITERAL = re.compile(r"""^[f$@]?["'`]https?://[^"'`$/\s{}#]+/""")


def _first_argument(line: str, after: int) -> str | None:
    """The first argument of the call whose `(` is at or just before `after`."""
    open_at = line.rfind("(", 0, after)
    if open_at < 0:
        return None
    close = _balanced(line, open_at)
    args = _split_args(line[open_at + 1: close if close is not None else len(line)])
    return args[0] if args else None


def _url_constants(text: str) -> dict[str, str]:
    return {m.group("name"): m.group("url") for m in _URL_CONSTANT.finditer(text)}


# A constant at the start of the URL argument: `${BASE}`, `BASE + "`,
# f"{BASE}" / $"{BASE}", "#{BASE}". What follows the match is the next
# literal character of the URL.
_CONSTANT_PREFIX = re.compile(
    r"""^(?:`\$\{\s*(?P<a>[\w$]+)\s*\}|(?P<b>[A-Za-z_$][\w$]*)\s*\+\s*["'`]|[f$]?"\{(?P<c>\w+)\}|"#\{(?P<d>\w+)\})"""
)


def _fixed_host(after_call: str, constants: dict[str, str]) -> bool:
    """Does the first argument start with a scheme, a host, and then a path?"""
    arg = after_call.lstrip()
    if _FIXED_HOST_LITERAL.match(arg):
        return True
    m = _CONSTANT_PREFIX.match(arg)
    url = constants.get(m.group("a") or m.group("b") or m.group("c") or m.group("d")) if m else None
    if not url:
        return False
    # Either the constant already contains a path, or the URL continues with one.
    return "/" in url.split("://", 1)[1] or arg[m.end():].startswith("/")


def _header_is_literal(matched: str, lineno: int, ctx: FileContext) -> bool:
    """The header whose `alg` is read was written by this code, not decoded from a token."""
    m = re.search(r"\$?(\w*(?:[Hh]eader|[Hh]dr|HEADER)\w*|(?:jwt|token|jws)?[Hh]ead)(?:\.alg|\[|->alg|\.get)", matched)
    found = ctx.assigned_from(m.group(1), lineno) if m else None
    return bool(found and re.match(r"\s*(?:\{|new\s+(?:Hash|Dictionary|HashMap)|array\s*\(|\[\s*['\"]alg)", found[1]))


_BARE_MERGE_CALL = re.compile(r"(?<![\w$.])(deepmerge|mergeDeep|defaultsDeep|setValue|setByPath|setPath)\s*\(")


def _without_own_merge_calls(findings: list[RawFinding], files: list[SourceFile]) -> list[RawFinding]:
    """
    A `mergeDeep(...)` the repository defines itself is judged by its body
    (structure.prototype_pollution, VX-JS-PROTO-MERGE), not by its name: a
    guarded merge is fine, and an unguarded one is reported once, at the call.
    """
    own = {fn.name for src in files if src.language == "javascript" for fn in src.defs}
    if not own:
        return findings
    out = []
    for f in findings:
        if f.extra.get("test_id") == "VX-JS-PROTO":
            m = _BARE_MERGE_CALL.search(f.evidence or "")
            if m and m.group(1) in own:
                continue
        out.append(f)
    return out


_BROWSER_SESSIONS = re.compile(r"\bformLogin\s*\(|\brememberMe\s*\(|\bloginPage\s*\(|\boauth2Login\s*\(")
_ECHOES_XML = re.compile(r"\.getTextContent\s*\(|\.getNodeValue\s*\(|\.getElementText\s*\(")
_RESPONDS = re.compile(r"@RestController\b|@ResponseBody\b|\bHttpServletResponse\b")


_SPLICED_NAME = re.compile(r"\+\s*([A-Za-z_$][\w$]*)\b(?!\s*[.(\[])|\$\{\s*([A-Za-z_$][\w$]*)\s*\}")
_NUMBER_CAST = re.compile(r"^\s*(?:Number|parseInt|parseFloat|Math\.\w+)\s*\(|^\s*\d+\s*;?\s*$")


def _only_numbers_spliced(text: str, lineno: int, ctx: FileContext) -> bool:
    names = [a or b for a, b in _SPLICED_NAME.findall(text)]
    if not names:
        return False
    for name in names:
        assigned = ctx.assigned_from(name, lineno)
        if not assigned or not _NUMBER_CAST.search(assigned[1]):
            return False
    return True


def _xxe_echoed(findings: list[RawFinding], files: list[SourceFile]) -> list[RawFinding]:
    """
    XXE whose parsed text goes back in the response is a direct file read
    (`<!ENTITY x SYSTEM "file:///etc/passwd">` comes back in the reply), not
    a blind one: high, not medium.
    """
    by_rel = {src.rel: "\n".join(src.lines) for src in files if src.language == "java"}
    for f in findings:
        if f.extra.get("test_id") != "VX-JAVA-XXE" or f.severity != "medium":
            continue
        text = by_rel.get(f.file_path or "", "")
        if _ECHOES_XML.search(text) and _RESPONDS.search(text):
            f.severity = "high"
            f.description += (
                " Here the parsed text is read with getTextContent() in a controller that returns "
                "it, so the contents of a file the entity names come straight back in the response."
            )
    return findings


_RULES_BY_LANGUAGE: dict[str, tuple[Rule, ...]] = {
    lang: tuple(r for r in RULES if lang in r.languages) for lang in SUPPORTED_LANGUAGES
}

def language_of(path: Path) -> str | None:
    return _EXTENSIONS.get(path.suffix.lower())


class PolyglotSASTScanner(ScannerBase):
    """Static analysis for the languages Bandit does not read."""

    name = "sast"

    def _skip(self, path: Path, rel: str) -> bool:
        parts = rel.replace("\\", "/").split("/")
        if any(seg.lower() in _EXCLUDED_SEGMENTS for seg in parts[:-1]):
            return True
        if parts[:2] == ["src", "test"]:
            return True
        name = parts[-1]
        if _TEST_FILENAME.search(name) or _GENERATED_NAME.search(name):
            return True
        try:
            return path.stat().st_size > _MAX_FILE_BYTES
        except OSError:
            return True

    def scan(self) -> list[RawFinding]:
        files: list[SourceFile] = []
        for path in sorted(self.repo_path.rglob("*")):
            language = language_of(path)
            if not language or not path.is_file() or self._is_ignored(path):
                continue
            rel = self._relative(path)
            if self._skip(path, rel):
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if path.suffix.lower() in jsp.EXTENSIONS:
                text = jsp.as_java(text)
            files.append(parse(rel, language, text.splitlines()))
        # Request input crosses files through function calls: a handler reads
        # it, a service in another file uses it. analyse() works out which
        # parameters and helpers carry it before any file is judged.
        flows = analyse(files)
        validators = redirects.validators(files)
        findings: list[RawFinding] = []
        contexts: dict[str, FileContext] = {}
        for src in files:
            ctx = contexts[src.rel] = flows[src.rel].context(src)
            findings.extend(self._scan_lines(src, ctx, validators))
        findings.extend(self._structural(files, contexts, self._templates()))
        return _xxe_echoed(_without_own_merge_calls(findings, files), files)

    def _templates(self) -> list[tuple[str, str, list[str]]]:
        """(path, engine, lines) of server-side templates, for their raw output."""
        out = []
        for path in sorted(self.repo_path.rglob("*")):
            engine = structure.TEMPLATE_EXTENSIONS.get(path.suffix.lower())
            if not engine or not path.is_file() or self._is_ignored(path):
                continue
            rel = self._relative(path)
            if self._skip(path, rel):
                continue
            try:
                out.append((rel, engine, path.read_text(encoding="utf-8", errors="ignore").splitlines()))
            except OSError:
                continue
        return out

    def _structural(
        self, files: list[SourceFile], contexts: dict[str, FileContext],
        templates: list[tuple[str, str, list[str]]],
    ) -> list[RawFinding]:
        make = self._structural_finding
        return [
            *structure.prototype_pollution(files, contexts, make),
            *structure.template_xss(templates, files, contexts, make),
            *structure.redos(files, make),
            *spring.check(files, make),
            *authn.weak_password_hash(files, make),
            *authn.cookie_sessions(files, make),
            *authn.permissive_cors(files, make),
        ]

    def _structural_finding(
        self, *, rule_id: str, title: str, severity: str, cwe: int, rel: str, line: int,
        evidence: str, description: str, fix: str, language: str = "javascript", category: str = "sast",
    ) -> RawFinding:
        return RawFinding(
            scanner=self.name,
            severity=severity,
            category=category,
            title=f"{title} ({rule_id})",
            description=description,
            file_path=rel,
            line_start=line,
            evidence=evidence.strip()[:_EVIDENCE_CHARS] or None,
            remediation=f"CWE-{cwe}. {fix}",
            extra={"confidence": "high" if rule_id != "VX-REDOS" else "medium", "test_id": rule_id,
                   "language": SUPPORTED_LANGUAGES[language]},
        )

    def scan_text(self, text: str, language: str, rel: str) -> list[RawFinding]:
        """One file on its own, with no other files to take input from."""
        src = parse(rel, language, text.splitlines())
        ctx = analyse([src])[rel].context(src)
        return [
            *self._scan_lines(src, ctx, redirects.validators([src])),
            *self._structural([src], {rel: ctx}, []),
        ]

    def _scan_lines(
        self, src: SourceFile, ctx: FileContext, validators: frozenset[str] = frozenset(),
    ) -> list[RawFinding]:
        lines, language, rel = src.lines, src.language, src.rel
        text = "\n".join(lines)
        # `function scandir($path)` defines a scandir; it does not call one.
        defined_at = {fn.line: fn.name for fn in src.defs}
        rules = _RULES_BY_LANGUAGE[language]
        active = [
            r for r in rules
            if not (r.file_unless and r.file_unless.search(text)) and (r.paths is None or r.paths.search(rel))
        ]
        url_constants = _url_constants(text)
        bound_sql = parameterised_template_lines(lines) if language == "javascript" else set()

        out: list[RawFinding] = []
        reported: dict[str, int] = {}
        for lineno, line in enumerate(lines, start=1):
            if len(line) > _MAX_LINE_CHARS or is_comment(line, language):
                continue
            for rule in active:
                match = rule.pattern.search(line)
                if not match:
                    continue
                if rule.unless and rule.unless.search(line):
                    continue
                if lineno in defined_at and re.search(rf"\b{re.escape(defined_at[lineno])}\s*\(", match.group(0)):
                    continue
                # A rule may name the argument that matters; then only that
                # argument's provenance counts, not everything else on the line.
                subject = match.group("arg") if "arg" in rule.pattern.groupindex else line
                if rule.first_arg:
                    # `ejs.render(PAGE, { name: req.query.name })` passes input as
                    # data, which is the fix; only the template argument counts.
                    subject = _first_argument(line, match.end()) or subject
                tainted = ctx.tainted(subject, lineno)
                if rule.when == "tainted" and not tainted:
                    continue
                if rule.cwe == 918 and _fixed_host(line[match.end():], url_constants):
                    continue
                if rule.id == "VX-JS-JWT-KEYALG" and any(
                    "algorithms" in nxt for nxt in lines[lineno: lineno + 3]
                ):
                    continue  # options object written over the next lines
                if rule.id == "VX-JAVA-CSRF-OFF" and not _BROWSER_SESSIONS.search(text):
                    continue  # API-only config (basic auth, tokens): no browser cookie to ride on
                if rule.id == "VX-JWT-ALG-HEADER" and _header_is_literal(match.group(0), lineno, ctx):
                    continue  # `const header = { alg: 'HS256' }` when signing
                if rule.cwe == 601:
                    dest = redirects.target(rule.id, line, match.end())
                    if dest is not None and redirects.stays_on_site(
                        rule.id, dest, lineno, lines, ctx, validators, _fixed_host(dest, url_constants),
                    ):
                        continue
                if rule.when == "spliced" and rule.cwe == 89 and lineno in bound_sql:
                    continue  # prisma.$queryRaw`...${x}` binds x as a parameter
                if rule.when == "spliced" and not ctx.dynamic(line, values_only=True, lineno=lineno):
                    continue
                if rule.id == "VX-JS-NOSQL-WHERE" and _only_numbers_spliced(line[match.start():], lineno, ctx):
                    continue  # `'this.product == ' + Number(id)`: a number cannot rewrite the code
                if rule.when == "dynamic" and not (tainted or ctx.dynamic(subject if rule.first_arg else line, lineno=lineno)):
                    continue
                last = reported.get(rule.id)
                if rule.when == "tainted" and last is not None and lineno - last <= _SAME_ISSUE_SPAN:
                    # `target = join(dir, name)` then `send(target)`: one issue
                    # traced across two lines, reported once at its first line.
                    reported[rule.id] = lineno
                    continue
                reported[rule.id] = lineno
                origin = ctx.origin(subject, lineno) if tainted else None
                out.append(self._finding(rule, language, rel, lineno, line, tainted, origin))
        return out

    def _finding(
        self, rule: Rule, language: str, rel: str, lineno: int, line: str, tainted: bool,
        origin: str | None = None,
    ) -> RawFinding:
        severity = rule.severity
        if tainted and rule.tainted_severity:
            severity = rule.tainted_severity
        description = rule.why
        if origin:
            description += f"\n\nRequest input reaches this line from another function: {origin}."
        elif tainted and rule.when != "tainted":
            description += "\n\nRequest input reaches this line."
        confidence = rule.confidence
        if tainted and rule.confidence == "medium" and not origin:
            # Source and sink in one place is as sure as this scanner gets; a
            # flow inferred across calls by name stays at medium.
            confidence = "high"
        extra = {"confidence": confidence, "test_id": rule.id, "language": SUPPORTED_LANGUAGES[language]}
        if origin:
            extra["taint_origin"] = origin
        return RawFinding(
            scanner=self.name,
            severity=severity,
            category=rule.category,
            title=f"{rule.name} ({rule.id})",
            description=description,
            file_path=rel,
            line_start=lineno,
            evidence=line.strip()[:_EVIDENCE_CHARS] or None,
            remediation=f"CWE-{rule.cwe}. {rule.fix}",
            extra=extra,
        )
