"""
Python checks Bandit has no rule for: SSRF, path traversal, unverified JWTs.

Purpose:
- Report a request to a customer-chosen URL, a file path built from request
  input, and a JWT decoded with its signature check turned off.

Each of the first two is a call that is fine with the service's own values and
wrong with the customer's, so a name match cannot judge it (that is why Bandit
has no rule). This reads the code with `ast` and follows request input through
assignments inside one function:

- Sources: Flask/Werkzeug and Starlette request attributes (`request.args`,
  `request.json`, `request.query_params`...), Django's (`request.GET`...), and
  the plain parameters of a FastAPI-style route function.
- Sinks: HTTP clients (requests, httpx, urllib) for SSRF; file opens,
  `send_file`, `FileResponse`, `os.path.join` and friends for traversal.
- What clears input: `os.path.basename`, `secure_filename`, a number or UUID
  conversion. A function that checks the URL's host, or that the resolved path
  stays inside its directory, is taken as handling it.

Deliberately narrow. Flow across functions is not followed, so a value passed
into a helper is missed; that is what the AI triage agent's candidates are
for. A narrow rule that is right keeps its findings worth reading.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

from app.scanners.base import RawFinding

# Attributes of a request object that carry what the client sent.
_REQUEST_ATTRS = {
    # Flask / Werkzeug
    "args", "form", "values", "json", "data", "files", "headers", "cookies",
    "get_json", "get_data", "view_args", "stream",
    # Starlette / FastAPI
    "query_params", "path_params", "body",
    # Django
    "GET", "POST", "FILES", "COOKIES", "META", "body",
}
_REQUEST_NAMES = {"request", "req", "self.request"}

# Calls whose result no longer carries the input's shape.
_CLEANERS = {
    "basename", "secure_filename", "int", "float", "bool", "len", "UUID", "uuid4",
    "quote", "quote_plus", "escape", "hash", "hexdigest", "sha256", "md5",
}
# A project's own validator: `validate_path_is_safe(p)`, `sanitize_filename(p)`.
_CLEANER_WORDS = re.compile(r"(?i)safe|sanitiz|validat|clean_?(?:path|name|file)")

_HTTP_CLIENTS = {"requests", "httpx", "urllib3", "aiohttp"}
_HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "request", "stream"}

# File sinks: calls that open, serve or change a file. `send_from_directory`
# is not here: it joins safely by design. `os.path.join` and `Path` are not
# sinks either, because building a path is not using it (an S3 key, a URL
# path); input flows through them into the call that does.
_PATH_SINKS = {
    "open", "io.open", "os.open", "os.remove", "os.unlink", "os.rmdir", "os.listdir",
    "send_file", "FileResponse", "shutil.copy", "shutil.copyfile", "shutil.move", "shutil.rmtree",
}

# Route decorators: `@app.get(...)`, `@router.post(...)`, `@bp.route(...)`.
_ROUTE_DECORATORS = {"get", "post", "put", "patch", "delete", "route", "api_route", "websocket"}
# FastAPI parameter markers that mean "from the request".
_PARAM_MARKERS = {"Query", "Path", "Form", "Body", "Header", "Cookie"}
_TEXT_ANNOTATIONS = {"str", "HttpUrl", "AnyUrl", "AnyHttpUrl", "Url"}

# Words that show a function checks where a URL points.
_HOST_CHECKS = {"hostname", "netloc", "is_safe_url", "url_has_allowed_host_and_scheme",
                "ALLOWED_HOSTS", "allowed_hosts", "ALLOWLIST", "allowlist", "is_private", "ip_address"}
# Calls that show a function checks where a path ends up.
_CONTAINMENT_CHECKS = {"is_relative_to", "commonpath", "safe_join", "realpath", "resolve"}

_SSRF_FIX = (
    "Do not fetch customer-supplied URLs from inside the network. If the feature "
    "needs it, allow-list hosts, resolve and reject private, loopback and "
    "link-local addresses (169.254.169.254 above all), and disable redirects."
)
_PATH_FIX = (
    "Reduce the input to a bare file name (os.path.basename or "
    "werkzeug's secure_filename), or resolve the path and check it is still "
    "inside the intended directory (Path.is_relative_to). Flask's "
    "send_from_directory does this for you."
)
_JWT_FIX = (
    "Verify the signature: pass the key and an explicit algorithms=[...] list to "
    "jwt.decode, and never options={'verify_signature': False} for a token you "
    "then trust."
)


@dataclass
class Hit:
    kind: str          # ssrf | path_traversal | jwt_unverified
    line: int
    direct: bool       # the request input is in the call itself


def _dotted(node: ast.AST) -> str:
    """`os.path.join` for the func of a call; '' when it is not a plain name chain."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def _is_source(node: ast.AST) -> bool:
    """`request.args`, `request.args["q"]`, `request.get_json()`..."""
    if isinstance(node, ast.Attribute) and node.attr in _REQUEST_ATTRS:
        return _dotted(node.value) in _REQUEST_NAMES
    return False


class _Taint:
    def __init__(self, names: set[str]) -> None:
        self.names = set(names)

    def of(self, node: ast.AST | None) -> tuple[bool, bool]:
        """(tainted, direct): direct means a request attribute is in `node` itself."""
        if node is None:
            return False, False
        if isinstance(node, ast.Call):
            name = _dotted(node.func).rsplit(".", 1)[-1]
            if name in _CLEANERS or _CLEANER_WORDS.search(name):
                return False, False
        if _is_source(node):
            return True, True
        if isinstance(node, ast.Name):
            return node.id in self.names, False
        tainted = direct = False
        for child in ast.iter_child_nodes(node):
            t, d = self.of(child)
            tainted, direct = tainted or t, direct or d
        return tainted, direct

    def bind(self, target: ast.AST) -> None:
        if isinstance(target, ast.Name):
            self.names.add(target.id)
        elif isinstance(target, ast.Tuple | ast.List):
            for elt in target.elts:
                self.bind(elt)
        elif isinstance(target, ast.Starred):
            self.bind(target.value)


def _route_params(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    """Parameters a route function receives from the request."""
    is_route = any(
        isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in _ROUTE_DECORATORS
        for d in fn.decorator_list
    )
    if not is_route:
        return set()
    args = [*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs]
    defaults = [None] * (len(fn.args.posonlyargs) + len(fn.args.args) - len(fn.args.defaults))
    defaults += list(fn.args.defaults) + list(fn.args.kw_defaults)
    out: set[str] = set()
    for arg, default in zip(args, defaults, strict=False):
        if isinstance(default, ast.Call):
            marker = _dotted(default.func).rsplit(".", 1)[-1]
            if marker in _PARAM_MARKERS:
                out.add(arg.arg)
            continue  # Depends(...) and the like: the service's own objects
        ann = arg.annotation
        names = {n.id for n in ast.walk(ann) if isinstance(n, ast.Name)} if ann else set()
        names |= {n.attr for n in ast.walk(ann) if isinstance(n, ast.Attribute)} if ann else set()
        # Plain path and query parameters (`name: str`). Flask route params
        # (`<name>` in the rule) arrive unannotated.
        if (ann is None and arg.arg not in ("self", "cls", "request", "db", "session")) or names & _TEXT_ANNOTATIONS:
            out.add(arg.arg)
    return out


def _url_parts(node: ast.AST) -> list[ast.AST]:
    """The pieces a URL expression is built from, left to right."""
    if isinstance(node, ast.JoinedStr):
        return [v.value if isinstance(v, ast.FormattedValue) else v for v in node.values]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _url_parts(node.left) + _url_parts(node.right)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        return _url_parts(node.left)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return _url_parts(node.func.value)
    return [node]


def _fixed_host(node: ast.AST | None, taint: _Taint) -> bool:
    """
    Input reaches only the path: the URL starts with a written scheme, host and
    `/`, or with the service's own base URL (`settings.API_URL`) followed by a
    `/`. Without the slash, `BASE + name` could still become `https://api.x@evil`.
    """
    parts = _url_parts(node) if node is not None else []
    if not parts:
        return False
    first = parts[0]
    if isinstance(first, ast.Constant) and isinstance(first.value, str):
        text = first.value
        if "://" in text:
            rest = text.split("://", 1)[1]
            return "/" in rest and not rest.startswith("/")
        return False
    if len(parts) > 1 and not taint.of(first)[0]:
        nxt = parts[1]
        return isinstance(nxt, ast.Constant) and isinstance(nxt.value, str) and nxt.value.startswith("/")
    return False


def _url_arg(call: ast.Call, method: str) -> ast.AST | None:
    for kw in call.keywords:
        if kw.arg == "url":
            return kw.value
    index = 1 if method == "request" else 0
    return call.args[index] if len(call.args) > index else None


def _is_http_call(call: ast.Call) -> str | None:
    name = _dotted(call.func)
    parts = name.split(".")
    if len(parts) == 2 and parts[0] in _HTTP_CLIENTS and parts[1] in _HTTP_METHODS:
        return parts[1]
    if parts[-1] == "urlopen":
        return "get"
    return None


def _jwt_unverified(call: ast.Call) -> bool:
    if _dotted(call.func) not in ("jwt.decode", "jose.jwt.decode"):
        return False
    for kw in call.keywords:
        if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
            return True  # PyJWT < 2
        if kw.arg == "options" and isinstance(kw.value, ast.Dict):
            for k, v in zip(kw.value.keys, kw.value.values, strict=False):
                if (
                    isinstance(k, ast.Constant) and k.value in ("verify_signature", "verify")
                    and isinstance(v, ast.Constant) and v.value is False
                ):
                    return True
        if kw.arg == "algorithms" and isinstance(kw.value, ast.List | ast.Tuple):
            if any(isinstance(e, ast.Constant) and str(e.value).lower() == "none" for e in kw.value.elts):
                return True
    return False


_VERIFY_KEYWORDS = {"key", "algorithms", "audience", "issuer", "verify_aud", "verify_exp", "options"}


def _verifying_decode(node: ast.AST) -> bool:
    """A decode that checks the token: jwt.decode(token, key, ...) or a wrapper's decode(token, verify_aud=...)."""
    if not isinstance(node, ast.Call) or _jwt_unverified(node):
        return False
    func = _dotted(node.func)
    if func in ("jwt.decode", "jose.jwt.decode"):
        return True
    # `bytes.decode("utf-8")` takes one argument and none of these keywords.
    return func.rsplit(".", 1)[-1] == "decode" and (
        len(node.args) >= 2 or any(kw.arg in _VERIFY_KEYWORDS for kw in node.keywords)
    )


def _names_in(fn: ast.AST) -> set[str]:
    out: set[str] = set()
    for n in ast.walk(fn):
        if isinstance(n, ast.Name):
            out.add(n.id)
        elif isinstance(n, ast.Attribute):
            out.add(n.attr)
    return out


def _scan_function(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> list[Hit]:
    taint = _Taint(_route_params(fn))
    body_nodes = [n for n in ast.walk(fn) if n is not fn]
    # Source order, so `x = request.args[...]` taints `x` before `open(x)`.
    body_nodes.sort(key=lambda n: (getattr(n, "lineno", 0), getattr(n, "col_offset", 0)))
    # A nested function is scanned on its own.
    nested = {id(n) for d in body_nodes if isinstance(d, ast.FunctionDef | ast.AsyncFunctionDef)
              for n in ast.walk(d)}
    names = _names_in(fn)
    checks_host = bool(names & _HOST_CHECKS)
    checks_path = bool(names & _CONTAINMENT_CHECKS) or any("traversal" in n.lower() for n in names)

    hits: list[Hit] = []
    seen: set[tuple[str, int]] = set()
    unverified: list[int] = []

    for node in body_nodes:
        if id(node) in nested:
            continue
        if isinstance(node, ast.Assign):
            if taint.of(node.value)[0]:
                for t in node.targets:
                    if (
                        isinstance(t, ast.Tuple) and len(t.elts) == 2 and isinstance(node.value, ast.Call)
                        and _dotted(node.value.func).endswith("path.split")
                    ):
                        taint.bind(t.elts[0])  # `head, tail = split(p)`: tail has no separator
                    else:
                        taint.bind(t)
            else:
                # `p = validate_path_is_safe(p)`: the name now holds a clean value.
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        taint.names.discard(t.id)
        elif isinstance(node, ast.AnnAssign | ast.AugAssign | ast.NamedExpr):
            if node.value is not None and taint.of(node.value)[0]:
                taint.bind(node.target)
        elif isinstance(node, ast.For | ast.comprehension):
            if taint.of(node.iter)[0]:
                taint.bind(node.target)
        elif isinstance(node, ast.withitem):
            if node.optional_vars is not None and taint.of(node.context_expr)[0]:
                taint.bind(node.optional_vars)
        elif isinstance(node, ast.Call):
            if _dotted(node.func) in ("jwt.decode", "jose.jwt.decode"):
                if _jwt_unverified(node):
                    unverified.append(node.lineno)
                continue
            method = _is_http_call(node)
            if method and not checks_host:
                url = _url_arg(node, method)
                tainted, direct = taint.of(url)
                if tainted and not _fixed_host(url, taint) and ("ssrf", node.lineno) not in seen:
                    seen.add(("ssrf", node.lineno))
                    hits.append(Hit("ssrf", node.lineno, direct))
                continue
            name = _dotted(node.func)
            if not checks_path and (name in _PATH_SINKS or name.rsplit(".", 1)[-1] in ("send_file", "FileResponse")):
                args = [*node.args, *(kw.value for kw in node.keywords if kw.arg in (None, "path", "file", "filename", "path_or_file"))]
                results = [taint.of(a) for a in args]
                if any(t for t, _ in results):
                    line = node.lineno
                    # `send_file(os.path.join(DIR, name))` is one issue: the outer call is reported.
                    if not any(k == "path_traversal" and abs(ln - line) <= 2 for k, ln in seen):
                        seen.add(("path_traversal", line))
                        hits.append(Hit("path_traversal", line, any(d for _, d in results)))

    if unverified:
        hits.append(Hit("jwt_unverified", unverified[0], True))
    return hits


def scan_source(text: str) -> list[Hit]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return []
    hits: list[Hit] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            hits.extend(_scan_function(node))
    # A module that verifies tokens somewhere uses unverified decodes to peek
    # (which issuer, which key, is it ours) before verifying. Only a module
    # that never verifies is reported.
    verifies = any(_verifying_decode(n) for n in ast.walk(tree))
    # Module-level jwt.decode with verification off (scripts, settings).
    for node in tree.body:
        for sub in ast.walk(node):
            if isinstance(sub, ast.FunctionDef | ast.AsyncFunctionDef):
                break
            if isinstance(sub, ast.Call) and _jwt_unverified(sub):
                hits.append(Hit("jwt_unverified", sub.lineno, True))
    if verifies:
        hits = [h for h in hits if h.kind != "jwt_unverified"]
    return sorted(hits, key=lambda h: h.line)


_RULES = {
    "ssrf": (
        "VX-PY-SSRF", "Server-side request forgery: request to a customer-supplied URL", "high", 918,
        "The server fetches whatever address the customer names, including internal "
        "services and the cloud metadata endpoint.", _SSRF_FIX,
    ),
    "path_traversal": (
        "VX-PY-PATH", "Path traversal: file path built from request input", "high", 22,
        "A name like ../../etc/passwd, or an absolute path, which os.path.join lets "
        "replace the base directory entirely, reaches files outside the intended one.", _PATH_FIX,
    ),
    "jwt_unverified": (
        "VX-PY-JWT", "JWT signature not verified", "critical", 347,
        "The token is decoded with signature verification turned off, so anyone can "
        "write a token claiming to be any user and it is accepted.", _JWT_FIX,
    ),
}


def findings_for_file(scanner: str, rel: str, text: str) -> list[RawFinding]:
    lines = text.splitlines()
    out: list[RawFinding] = []
    for hit in scan_source(text):
        rule_id, title, severity, cwe, why, fix = _RULES[hit.kind]
        code = lines[hit.line - 1].strip() if 0 < hit.line <= len(lines) else ""
        out.append(RawFinding(
            scanner=scanner,
            severity=severity,
            category="sast",
            title=f"{title} ({rule_id})",
            description=why + ("" if hit.kind == "jwt_unverified" else "\n\nRequest input reaches this call."),
            file_path=rel,
            line_start=hit.line,
            evidence=code[:300] or None,
            remediation=f"CWE-{cwe}. {fix}",
            extra={
                "confidence": "high" if hit.direct else "medium",
                "test_id": rule_id, "language": "Python",
            },
        ))
    return out


def is_python(path: Path) -> bool:
    return path.suffix.lower() == ".py"
