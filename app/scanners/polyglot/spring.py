"""
Java checks that need more than one line or more than one file: what a Spring
application's interceptor tables cover, what a route lets the caller choose,
what an upload keeps, and trust managers spread over several lines.

Found on the "stockroom" report (09.12.2026), a Spring MVC service that guards
its routes with hand-written HandlerInterceptors rather than Spring Security:

- **A write route the role table forgets** (CWE-862). `RoleInterceptor` lists
  `new Rule("POST", "/api/stock/counts", Role.CLERK)` and `.../transfers`, but
  not `/api/stock/adjustments`, and the handler checks nothing: any signed-in
  viewer writes stock off. Reported only when a sibling route of the same
  controller is in the table (so the table is how this app guards writes) and
  the handler itself does not compare the caller's role.
- **A role the caller picks** (CWE-269). An invite or create route that stores
  `body.role()` without comparing it to the caller's role lets a manager mint an
  admin. Quiet when the route is gated at the top role, or the handler compares
  roles (`atLeast`, `compareTo`, `!= Role.ADMIN`, an allowed set).
- **State-changing routes outside the CSRF interceptor** (CWE-352). A custom
  CSRF interceptor registered for `/api/**` leaves `/account/password` open
  when that path is session-authenticated. Reported once per controller.
- **An upload that keeps the client's extension** (CWE-434). `.html` or `.svg`
  stored under the original extension and served back inline runs script on
  the application's own origin. Quiet with an extension allow-list.
- **A trust manager whose `checkServerTrusted` does nothing** (CWE-295), written
  over several lines; the one-line form is a line rule (`VX-JAVA-TLS`).
"""
from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from app.scanners.base import RawFinding
from app.scanners.polyglot.flow import SourceFile

_VERBS = {"Get": "GET", "Post": "POST", "Put": "PUT", "Delete": "DELETE", "Patch": "PATCH"}
_WRITE_VERBS = frozenset({"POST", "PUT", "DELETE", "PATCH"})

_MAPPING = re.compile(r"^\s*@(?P<verb>Get|Post|Put|Delete|Patch|Request)Mapping\b\s*(?:\((?P<args>.*)\))?")
_CLASS = re.compile(r"\b(?:class|record|interface)\s+(?P<name>\w+)")
_STRING = re.compile(r'"((?:[^"\\]|\\.)*)"')
_REQUEST_METHOD = re.compile(r"RequestMethod\.(GET|POST|PUT|DELETE|PATCH)")


@dataclass
class Route:
    file: str
    cls: str
    line: int          # the mapping annotation
    verb: str
    path: str
    body: str          # annotations + signature + method body
    consumes_json: bool


def _first_path(args: str | None) -> str:
    if not args:
        return ""
    named = re.search(r'\b(?:path|value)\s*=\s*\{?\s*"([^"]*)"', args)
    if named:
        return named.group(1)
    if re.match(r'\s*\{?\s*"', args):
        m = _STRING.search(args)
        return m.group(1) if m else ""
    return ""


def _join(prefix: str, path: str) -> str:
    full = "/" + "/".join(p.strip("/") for p in (prefix, path) if p.strip("/"))
    return full


def _block_end(lines: list[str], start: int) -> int:
    """Index of the line closing the first `{` at or after `start` (0-based)."""
    depth = 0
    opened = False
    for i in range(start, len(lines)):
        line = re.sub(r'"(?:[^"\\]|\\.)*"', '""', lines[i])
        for ch in line:
            if ch == "{":
                depth += 1
                opened = True
            elif ch == "}":
                depth -= 1
                if opened and depth == 0:
                    return i
    return len(lines) - 1


def routes(files: list[SourceFile]) -> list[Route]:
    """Spring MVC handler methods: verb, full path, and the method's text."""
    out: list[Route] = []
    for src in files:
        if src.language != "java" or not any("Mapping" in line for line in src.lines):
            continue
        lines = src.lines
        prefix = ""
        cls = ""
        pending_class_mapping: str | None = None
        i = 0
        while i < len(lines):
            line = lines[i]
            m = _MAPPING.match(line)
            if m and not cls:
                pending_class_mapping = _first_path(m.group("args"))
                i += 1
                continue
            c = _CLASS.search(line)
            if c and not line.lstrip().startswith(("//", "*", "record")) and not cls:
                cls = c.group("name")
                prefix = pending_class_mapping or ""
                i += 1
                continue
            if m and cls:
                verb = _VERBS.get(m.group("verb"))
                args = m.group("args") or ""
                if verb is None:
                    rm = _REQUEST_METHOD.search(args)
                    verb = rm.group(1) if rm else "GET"
                # The method starts at the first line after the annotations.
                j = i + 1
                while j < len(lines) and lines[j].lstrip().startswith("@"):
                    j += 1
                end = _block_end(lines, j)
                body = "\n".join(lines[i: end + 1])
                out.append(Route(
                    file=src.rel, cls=cls, line=i + 1, verb=verb,
                    path=_join(prefix, _first_path(m.group("args"))), body=body,
                    consumes_json="APPLICATION_JSON" in args or "application/json" in args,
                ))
                i = end + 1
                continue
            i += 1
    return out


# ── Interceptor tables ──────────────────────────────────────────────────────

def _ant(pattern: str) -> re.Pattern[str]:
    out = ""
    i = 0
    while i < len(pattern):
        if pattern.startswith("/**", i):
            out += "(?:/.*)?"
            i += 3
        elif pattern.startswith("**", i):
            out += ".*"
            i += 2
        elif pattern[i] == "*":
            out += "[^/]*"
            i += 1
        elif pattern[i] == "{":
            close = pattern.find("}", i)
            out += "[^/]+"
            i = close + 1 if close > 0 else i + 1
        else:
            out += re.escape(pattern[i])
            i += 1
    return re.compile(out + "/?")


def _concrete(path: str) -> str:
    """`/api/users/{id}/role` → `/api/users/x/role`, to match against Ant patterns."""
    return re.sub(r"\{[^}]*\}", "x", path) or "/"


def _matches(patterns: list[str], path: str) -> bool:
    concrete = _concrete(path)
    return any(_ant(p).fullmatch(concrete) for p in patterns)


@dataclass
class Registration:
    name: str
    include: list[str]
    exclude: list[str]


_ADD_INTERCEPTOR = re.compile(r"\.addInterceptor\s*\(\s*(?:new\s+)?(?P<name>[\w.]+)")


def registrations(files: list[SourceFile]) -> list[Registration]:
    """`registry.addInterceptor(x).addPathPatterns(...).excludePathPatterns(...)`."""
    out: list[Registration] = []
    for src in files:
        if src.language != "java":
            continue
        text = "\n".join(src.lines)
        if "addInterceptor" not in text:
            continue
        for m in _ADD_INTERCEPTOR.finditer(text):
            stmt_end = text.find(";", m.end())
            stmt = text[m.end(): stmt_end if stmt_end > 0 else len(text)]
            include: list[str] = []
            exclude: list[str] = []
            for call in re.finditer(r"\.(addPathPatterns|excludePathPatterns)\s*\(([^)]*)\)", stmt):
                target = include if call.group(1) == "addPathPatterns" else exclude
                target.extend(_STRING.findall(call.group(2)))
            out.append(Registration(m.group("name").split(".")[-1], include or ["/**"], exclude))
    return out


@dataclass
class RoleRule:
    verb: str
    pattern: str
    role: str


_ROLE_RULE = re.compile(
    r'\bnew\s+\w+\s*\(\s*"(?P<verb>GET|POST|PUT|DELETE|PATCH)"\s*,\s*"(?P<pattern>/[^"]*)"\s*,\s*(?:\w+\.)?(?P<role>[A-Z_]+)\s*\)'
)


# Spring Security: `.requestMatchers(HttpMethod.POST, "/api/x/**").hasRole("ADMIN")`
# (also antMatchers / mvcMatchers). Routes it permits to everyone are not "covered".
_MATCHER_RULE = re.compile(
    r"\.(?:requestMatchers|antMatchers|mvcMatchers)\s*\(\s*HttpMethod\.(?P<verb>GET|POST|PUT|DELETE|PATCH)\s*,"
    r"(?P<patterns>[^)]*)\)\s*\.\s*(?P<how>hasRole|hasAnyRole|hasAuthority|hasAnyAuthority|access)\s*\((?P<role>[^)]*)\)"
)


def role_rules(files: list[SourceFile]) -> list[RoleRule]:
    out: list[RoleRule] = []
    for src in files:
        if src.language != "java":
            continue
        text = "\n".join(src.lines)
        if "HandlerInterceptor" in text or "Filter" in text:
            out.extend(RoleRule(m.group("verb"), m.group("pattern"), m.group("role")) for m in _ROLE_RULE.finditer(text))
        for m in _MATCHER_RULE.finditer(text):
            role = (_STRING.findall(m.group("role")) or ["?"])[0].removeprefix("ROLE_")
            out.extend(RoleRule(m.group("verb"), p, role) for p in _STRING.findall(m.group("patterns")))
    return out


_METHOD_SECURITY = re.compile(r"@(?:PreAuthorize|Secured|RolesAllowed|PostAuthorize)\b")


def _covering_rule(rules: list[RoleRule], route: Route) -> RoleRule | None:
    # First match wins, as in a hand-written loop over the table.
    for r in rules:
        if r.verb == route.verb and _matches([r.pattern], route.path):
            return r
    return None


def _role_order(files: list[SourceFile]) -> list[str]:
    for src in files:
        if src.language != "java":
            continue
        text = "\n".join(src.lines)
        m = re.search(r"\benum\s+Role\s*\{\s*([A-Z_][A-Z_\s,]*?)\s*[;}]", text)
        if m:
            return [v.strip() for v in m.group(1).split(",") if v.strip()]
    return []


_ROLE_CHECK = re.compile(
    r"\.role\(\)|\.getRole\(\)|\bhas(?:Any)?(?:Role|Authority)\b|\bisAdmin\b|\batLeast\s*\(|@PreAuthorize|@Secured|@RolesAllowed"
    r"|\bisUserInRole\s*\(|\bcheckPermission\w*\s*\(|\brequire\w*(?:Role|Permission|Admin|Manager)\w*\s*\("
)


# The caller's own account: any signed-in user may change it, so no role applies.
_SELF_SERVICE = re.compile(
    r"(?i)/[^/]*(?:\bme\b|self|center|profile|passw|pass\b|pwd|avatar|email|account|settings|pref|logout|signout)[^/]*/?(?:\{[^}]*\})?$"
)


def _class_secured(files: list[SourceFile], route: Route) -> bool:
    """A class-level @PreAuthorize covers every method of the controller."""
    for src in files:
        if src.rel != route.file:
            continue
        first = next((i for i, line in enumerate(src.lines)
                      if _CLASS.search(line) and not line.lstrip().startswith(("//", "*"))), 0)
        head = "\n".join(src.lines[: first + 1])
        return bool(_METHOD_SECURITY.search(head))
    return False


def missing_authorization(
    files: list[SourceFile], route_list: list[Route], make: Callable[..., RawFinding],
) -> list[RawFinding]:
    rules = role_rules(files)
    if len(rules) < 3 and not any(_METHOD_SECURITY.search(r.body) for r in route_list):
        return []
    order = _role_order(files)
    lowest = order[0] if order else None
    by_class: dict[tuple[str, str], list[Route]] = {}
    for r in route_list:
        if r.verb in _WRITE_VERBS:
            by_class.setdefault((r.file, r.cls), []).append(r)
    out: list[RawFinding] = []
    for group in by_class.values():
        table = [r for r in group if _covering_rule(rules, r)]
        if table and all(_covering_rule(rules, r).role == lowest for r in table):
            table = []  # siblings need only the lowest role: an unlisted route loses nothing
        # Method security: siblings carry @PreAuthorize / @Secured, this one does not.
        annotated = [r for r in group if _METHOD_SECURITY.search(r.body.split("{", 1)[0])]
        covered = table or annotated
        if not covered or (annotated and _class_secured(files, group[0])):
            continue  # this controller is not guarded route by route
        for r in group:
            if r in table or r in annotated or _ROLE_CHECK.search(r.body) or _SELF_SERVICE.search(r.path):
                continue
            siblings = ", ".join(f"{c.verb} {c.path}" for c in covered[:3])
            out.append(make(
                rule_id="VX-JAVA-AUTHZ-MISSING", title="Write route with no role check",
                severity="high", cwe=862, rel=r.file, line=r.line, evidence=r.body.splitlines()[0],
                language="java",
                description=(
                    f"`{r.verb} {r.path}` changes data, but no role rule (interceptor table, Spring "
                    "Security matcher or @PreAuthorize) covers it and the handler does not check the "
                    f"caller's role. Its siblings ({siblings}) are covered, so that is how this "
                    "application limits writes: this route is open to every signed-in account, "
                    "including the lowest role."
                ),
                fix=(
                    f"Add a rule for `{r.verb} {r.path}` with the minimum role it needs, or check the "
                    "caller's role in the handler. Consider denying unlisted write routes by default."
                ),
            ))
    return out


# ── Role chosen by the caller ───────────────────────────────────────────────

_BODY_PARAM = re.compile(r"@RequestBody\s+(?:[\w.<>]+\s+)?(?P<type>[\w.<>]+)\s+(?P<name>\w+)")
_ROLE_COMPARE = re.compile(
    r"\batLeast\s*\(|\bcompareTo\s*\(|\bordinal\s*\(|[!=]=\s*Role\.|Role\.\w+\s*[!=]=|\.role\(\)\s*[!=]=|\.getRole\(\)\s*[!=]="
    r"|(?i:allowed|assignable|grantable|invitable)\w*\s*\.\s*contains|EnumSet\.|\bcanAssign\w*\s*\(|\bcanGrant\w*\s*\("
)


def caller_chosen_role(
    files: list[SourceFile], route_list: list[Route], make: Callable[..., RawFinding],
) -> list[RawFinding]:
    rules = role_rules(files)
    order = _role_order(files)
    top = order[-1] if order else "ADMIN"
    out: list[RawFinding] = []
    for r in route_list:
        if r.verb not in _WRITE_VERBS:
            continue
        p = _BODY_PARAM.search(r.body)
        if not p:
            continue
        name = re.escape(p.group("name"))
        use = re.compile(
            rf"\b(?:insert|create|save|add|register|invite)\w*\s*\([^;]*\b{name}\s*\.\s*(?:role|getRole|roles|getRoles)\s*\(\)"
            rf"|\.setRoles?\s*\(\s*{name}\s*\.\s*(?:role|getRole|roles|getRoles)\s*\(\)"
        )
        hit = next((i for i, line in enumerate(r.body.splitlines()) if use.search(line)), None)
        if hit is None or _ROLE_COMPARE.search(r.body):
            continue
        gate = _covering_rule(rules, r)
        if gate and gate.role == top:
            continue
        lineno = r.line + hit
        out.append(make(
            rule_id="VX-JAVA-ROLE-ESCALATION", title="New account's role chosen by the caller",
            severity="high", cwe=269, rel=r.file, line=lineno, evidence=r.body.splitlines()[hit],
            language="java",
            description=(
                f"`{r.verb} {r.path}` stores the role sent in the request body without comparing it "
                "to the caller's own role"
                + (f" (the route needs only {gate.role})" if gate else "")
                + f": the caller can create an account with any role, {top} included, and sign in as it."
            ),
            fix=(
                "Allow only roles below the caller's (`body.role().ordinal() < me.role().ordinal()`), "
                "or a fixed set of invitable roles, and reject anything else with 403."
            ),
        ))
    return out


# ── CSRF interceptor coverage ───────────────────────────────────────────────

def csrf_gaps(
    files: list[SourceFile], route_list: list[Route], make: Callable[..., RawFinding],
) -> list[RawFinding]:
    regs = registrations(files)
    csrf = [g for g in regs if re.search(r"(?i)csrf|xsrf", g.name)]
    auth = [g for g in regs if re.search(r"(?i)auth|session|login", g.name) and g not in csrf]
    if not csrf or not auth:
        return []
    out: list[RawFinding] = []
    seen: set[tuple[str, str]] = set()
    for r in route_list:
        if r.verb not in _WRITE_VERBS or (r.file, r.cls) in seen or r.consumes_json:
            continue
        signed_in = any(_matches(g.include, r.path) and not _matches(g.exclude, r.path) for g in auth)
        protected = any(_matches(g.include, r.path) and not _matches(g.exclude, r.path) for g in csrf)
        if not signed_in or protected:
            continue
        seen.add((r.file, r.cls))
        open_routes = [x for x in route_list if (x.file, x.cls) == (r.file, r.cls) and x.verb in _WRITE_VERBS]
        names = ", ".join(f"{x.verb} {x.path}" for x in open_routes[:4])
        out.append(make(
            rule_id="VX-JAVA-CSRF-GAP", title="Signed-in write routes outside the CSRF check",
            severity="medium", cwe=352, rel=r.file, line=r.line, evidence=r.body.splitlines()[0],
            language="java",
            description=(
                f"The CSRF interceptor is registered for {', '.join(csrf[0].include)}, but {names} "
                "sit outside it while the session check covers them. A page on any other site can "
                "submit a form to these routes with the victim's cookie."
            ),
            fix=(
                "Register the CSRF interceptor for these paths too (or for `/**` minus the login "
                "route), and send the token from the forms."
            ),
        ))
    return out


# ── Upload keeps the client's extension ─────────────────────────────────────

_EXTENSION = re.compile(
    r"\bgetFilenameExtension\s*\(|\bFilenameUtils\.getExtension\s*\(|\bFileNameUtil\w*\.\w*[Ee]xt\w*\s*\("
    r"|\.lastIndexOf\s*\(\s*['\"]\.['\"]\s*\)|\.substring\s*\([^)]*lastIndexOf\s*\(\s*['\"]\.['\"]"
)
_EXT_ALLOW = re.compile(
    r"(?i)\b(?:allowed|whitelist|allowlist|permitted|accepted|safe)\w*\b|\bSet\.of\s*\(\s*\"|\bList\.of\s*\(\s*\""
    r"|\bcontains\s*\(\s*ext|\bequalsIgnoreCase\s*\(|\.matches\s*\(\s*\"|\bswitch\s*\(\s*ext"
)
_WRITE_FILE = re.compile(r"\bFiles\.(?:copy|write)\s*\(|\.transferTo\s*\(|\bnew\s+FileOutputStream\s*\(")


def unrestricted_upload(
    files: list[SourceFile], route_list: list[Route], make: Callable[..., RawFinding],
) -> list[RawFinding]:
    served_inline = any(
        src.language == "java" and any(
            re.search(r"ContentDisposition\.inline\s*\(|\bprobeContentType\s*\(", line) for line in src.lines
        )
        for src in files
    )
    out: list[RawFinding] = []
    for r in route_list:
        if r.verb not in _WRITE_VERBS or "MultipartFile" not in r.body or "getOriginalFilename" not in r.body:
            continue
        body_lines = r.body.splitlines()
        hit = next((i for i, line in enumerate(body_lines) if _EXTENSION.search(line)), None)
        if hit is None or not _WRITE_FILE.search(r.body) or _EXT_ALLOW.search(r.body):
            continue
        out.append(make(
            rule_id="VX-JAVA-UPLOAD", title="Upload stored with the extension the client chose",
            severity="high" if served_inline else "medium", cwe=434, rel=r.file, line=r.line + hit,
            evidence=body_lines[hit], language="java",
            description=(
                "The stored file keeps whatever extension the uploader sent, and nothing checks it "
                "against a list. An `.html` or `.svg` file"
                + (" served back inline with its probed content type" if served_inline else "")
                + " runs the uploader's script on this application's origin, with the session of "
                "whoever opens it."
            ),
            fix=(
                "Accept only the extensions the feature needs (`Set.of(\"pdf\", \"png\", \"jpg\")`), "
                "and serve uploads as `attachment` with `X-Content-Type-Options: nosniff`, ideally "
                "from a separate domain."
            ),
        ))
    return out


# ── Trust manager over several lines ────────────────────────────────────────

_CHECK_SERVER = re.compile(r"\bcheckServerTrusted\s*\([^)]*\)\s*(?:throws\s+[\w.,\s]+)?\{\s*$")


def empty_trust_managers(files: list[SourceFile], make: Callable[..., RawFinding]) -> list[RawFinding]:
    out: list[RawFinding] = []
    for src in files:
        if src.language != "java":
            continue
        lines = src.lines
        for i, line in enumerate(lines):
            if not _CHECK_SERVER.search(line):
                continue
            end = _block_end(lines, i)
            inner = "\n".join(lines[i + 1: end])
            inner = re.sub(r"//[^\n]*|/\*.*?\*/", "", inner, flags=re.S).strip()
            if inner not in ("", "return;"):
                continue
            out.append(make(
                rule_id="VX-JAVA-TLS", title="TLS certificate or hostname verification disabled",
                severity="high", cwe=295, rel=src.rel, line=i + 1, evidence=line, language="java",
                category="configuration",
                description=(
                    "This X509TrustManager's `checkServerTrusted` accepts every certificate. "
                    "Connections made with it are encrypted to whoever answers: anyone on the path "
                    "can present their own certificate, read the traffic and change it."
                ),
                fix=(
                    "Delete the custom trust manager and use the default SSLContext; if the peer "
                    "uses a private CA, load that CA into a trust store instead."
                ),
            ))
    return out


def check(files: list[SourceFile], make: Callable[..., RawFinding]) -> list[RawFinding]:
    java = [f for f in files if f.language == "java"]
    if not java:
        return []
    route_list = routes(java)
    return [
        *missing_authorization(java, route_list, make),
        *caller_chosen_role(java, route_list, make),
        *csrf_gaps(java, route_list, make),
        *unrestricted_upload(java, route_list, make),
        *empty_trust_managers(java, make),
    ]
