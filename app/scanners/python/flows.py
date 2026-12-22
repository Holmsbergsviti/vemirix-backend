"""
Python checks Bandit has no rule for: SSRF, path traversal, unverified JWTs,
SQL assembled from request input in pieces, and records fetched by an ID from
the URL with no ownership check (IDOR).

Purpose:
- Report a request to a customer-chosen URL, a file path built from request
  input, a JWT decoded with its signature check turned off, a query string
  that request input is interpolated into before it reaches `execute`, and a
  logged-in route that loads and returns any record whose ID the caller names.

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

Flow into a helper defined in the same file is followed one level deep: a
helper whose parameter reaches a sink is reported when a route passes it
request input (`fetch_image(request.form["url"])`). Flow across files is not;
that is what the AI triage agent's candidates are for. Flask route parameters
with an `int`, `float` or `uuid` converter are numbers, not text, and do not
count as input. Deliberately narrow: a narrow rule that is right keeps its
findings worth reading.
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
    "get_json", "get_data", "view_args", "stream", "url", "full_path", "query_string",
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
_HOST_CHECKS = {"is_safe_url", "url_has_allowed_host_and_scheme", "ALLOWED_HOSTS", "allowed_hosts",
                "ALLOWLIST", "allowlist", "is_private", "ip_address", "gethostbyname", "getaddrinfo"}
# `parsed.hostname` / `parsed.netloc` show a host check only when compared or
# handed to a checker: `if not parsed.netloc` only checks that a host exists.
_HOST_ATTRS = {"hostname", "netloc"}
_HOST_CHECKER = re.compile(r"(?i)allow|safe|valid|check|block|private|resolve|gethost|getaddr|ip_?addr|trusted")

# DB-API and ORM calls that take SQL text as their first argument.
_SQL_SINKS = {"execute", "executemany", "executescript", "exec_driver_sql", "raw", "mogrify"}
_SQL_ARG_NAMES = {"sql", "query", "statement", "operation", "raw_query"}
# Mutating a container with tainted input taints the container.
_CONTAINER_ADDERS = {"append", "extend", "insert", "add", "appendleft"}
# Flask route rule converters: `<int:item_id>`, `<path:name>`, `<name>`.
_ROUTE_CONVERTER = re.compile(r"<(?:(\w+)(?:\([^)]*\))?:)?(\w+)>")
_NUMERIC_CONVERTERS = {"int", "float", "uuid"}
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


# Template engines that compile their first argument as template source.
# A template is code: `{{ config.__class__.__init__.__globals__['os'] }}` runs
# commands in Jinja, Mako and Django alike. `string.Template` is not here:
# it only substitutes `$names` and cannot run code.
_TEMPLATE_MODULES = ("jinja2", "mako.template", "mako", "django.template", "flask")
_TEMPLATE_CALLS = {"render_template_string", "Template", "from_string"}
_TEMPLATE_FIX = (
    "Keep template source fixed: put the template in a file or a constant and pass "
    "values in as variables (`render_template_string(PAGE, message=text)`, then "
    "`{{ message }}` in the template). Never format a value into the template text."
)

# Names that hold a framework's signing key: Flask/Django `SECRET_KEY`,
# `app.secret_key`, Flask-JWT's `JWT_SECRET_KEY`, `SECRET_KEY_HMAC`...
_SIGNING_KEY_NAME = re.compile(r"(?i)^(?:secret_key|jwt_secret(?:_key)?|secret_key_\w+|session_secret|signing_key)$")
# A key this short is guessable whatever it says. Longer literal keys are the
# secrets scanner's (they are leaked, not guessed).
_GUESSABLE_KEY_MAX = 15
# A function whose name says it verifies, authenticates or loads the caller.
_AUTH_FUNCTION = re.compile(r"(?i)verif|valid|auth|login|current_user|get_user|identity|require|check_token|decode_token")


@dataclass
class Hit:
    kind: str          # ssrf | path_traversal | jwt_unverified | sql | idor | log_secret | upload | ssti | ssti_built | weak_key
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


def _constant_name(node: ast.AST) -> bool:
    """`HOSTS`, `config.HOSTS`: named as a constant by convention."""
    name = _dotted(node).rsplit(".", 1)[-1]
    return len(name) > 1 and name.isupper()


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
        # Input that picks an entry from a constant table is not the value it
        # picks: `HOSTS[name]` is the allowlist we tell people to write. A
        # `.get()` default still counts.
        if isinstance(node, ast.Subscript) and _constant_name(node.value):
            return False, False
        if (
            isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr == "get" and _constant_name(node.func.value)
        ):
            results = [self.of(d) for d in (*node.args[1:], *(k.value for k in node.keywords))]
            return any(t for t, _ in results), any(d for _, d in results)
        if _is_source(node):
            return True, True
        if isinstance(node, ast.Name):
            return node.id in self.names, False
        if isinstance(node, ast.ListComp | ast.SetComp | ast.GeneratorExp | ast.DictComp):
            # `",".join("?" for _ in ids)` is as many placeholders as ids, not
            # the ids: only what the comprehension yields carries input.
            local = _Taint(self.names)
            for gen in node.generators:
                if local.of(gen.iter)[0]:
                    local.bind(gen.target)
            parts = [node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]
            results = [local.of(p) for p in parts]
            return any(t for t, _ in results), any(d for _, d in results)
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


def _route_decorators(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> list[ast.Call]:
    return [
        d for d in fn.decorator_list
        if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in _ROUTE_DECORATORS
    ]


def _route_rule_params(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> dict[str, str]:
    """`{"item_id": "int"}` for `@bp.route("/items/<int:item_id>")`; FastAPI `{x}` gives ''."""
    out: dict[str, str] = {}
    for d in _route_decorators(fn):
        if not d.args or not isinstance(d.args[0], ast.Constant) or not isinstance(d.args[0].value, str):
            continue
        rule = d.args[0].value
        for conv, name in _ROUTE_CONVERTER.findall(rule):
            out[name] = conv or "string"
        for name in re.findall(r"\{(\w+)(?::\w+)?\}", rule):
            out.setdefault(name, "")
    return out


def _route_params(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    """Parameters a route function receives from the request."""
    if not _route_decorators(fn):
        return set()
    numeric = {n for n, conv in _route_rule_params(fn).items() if conv in _NUMERIC_CONVERTERS}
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
        if arg.arg in numeric:
            continue  # `<int:item_id>`: Flask has already made it a number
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


def _checks_host(fn: ast.AST) -> bool:
    """The function checks where a URL points: an allow-list, an IP check, or a compared host."""
    if _names_in(fn) & _HOST_CHECKS:
        return True
    for n in ast.walk(fn):
        if isinstance(n, ast.Compare):
            parts: list[ast.AST] = [n.left, *n.comparators]
        elif isinstance(n, ast.Call) and _HOST_CHECKER.search(_dotted(n.func).rsplit(".", 1)[-1] or "-"):
            parts = [*n.args, *(k.value for k in n.keywords)]
        else:
            continue
        if any(isinstance(a, ast.Attribute) and a.attr in _HOST_ATTRS for p in parts for a in ast.walk(p)):
            return True
    return False


def _allowlisted(fn: ast.AST) -> set[str]:
    """
    Names the function checks against a fixed set or pattern before use:
    `if sort not in COLUMNS`, `col.isidentifier()`, `re.fullmatch(r"\\w+", col)`.
    Interpolating such a value into SQL is how ORDER BY and column names are
    meant to be done.
    """
    out: set[str] = set()
    for n in ast.walk(fn):
        if isinstance(n, ast.Compare) and any(isinstance(op, ast.In | ast.NotIn) for op in n.ops):
            if isinstance(n.left, ast.Name):
                out.add(n.left.id)
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute):
            if n.func.attr in ("isdigit", "isdecimal", "isnumeric", "isalnum", "isalpha", "isidentifier"):
                if isinstance(n.func.value, ast.Name):
                    out.add(n.func.value.id)
            elif n.func.attr in ("match", "fullmatch") and len(n.args) >= 2 and isinstance(n.args[1], ast.Name):
                out.add(n.args[1].id)
    return out


class _Sql:
    """Strings that request input has been interpolated into, and where that happened."""

    def __init__(self, taint: _Taint, checked: set[str]) -> None:
        self.taint = taint
        self.checked = checked
        self.names: dict[str, int] = {}   # variable -> line the input went in

    def _input(self, node: ast.AST) -> bool:
        tainted, direct = self.taint.of(node)
        if not tainted or direct:
            return tainted
        used = {n.id for n in ast.walk(node) if isinstance(n, ast.Name) and n.id in self.taint.names}
        return not (used and used <= self.checked)

    def _text(self, node: ast.AST) -> bool:
        return (
            (isinstance(node, ast.Constant) and isinstance(node.value, str))
            or isinstance(node, ast.JoinedStr)
            or (isinstance(node, ast.Name) and node.id in self.names)
        )

    def built(self, node: ast.AST | None) -> int | None:
        """Line where request input is spliced into query text inside `node`, or None."""
        if node is None:
            return None
        # Already-built text reports where the input first went in.
        for sub in ast.walk(node):
            if isinstance(sub, ast.Name) and sub.id in self.names:
                return self.names[sub.id]
        for sub in ast.walk(node):
            if isinstance(sub, ast.JoinedStr):
                if any(isinstance(v, ast.FormattedValue) and self._input(v.value) for v in sub.values):
                    return sub.lineno
            elif isinstance(sub, ast.BinOp) and isinstance(sub.op, ast.Add):
                if (self._text(sub.left) and self._input(sub.right)) or (self._text(sub.right) and self._input(sub.left)):
                    return sub.lineno
            elif isinstance(sub, ast.BinOp) and isinstance(sub.op, ast.Mod):
                if self._text(sub.left) and self._input(sub.right):
                    return sub.lineno
            elif isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute) and self._text(sub.func.value):
                if sub.func.attr in ("format", "join") and any(
                    self._input(a) for a in [*sub.args, *(k.value for k in sub.keywords)]
                ):
                    return sub.lineno
        return None

    def assign(self, target: ast.AST, line: int | None) -> None:
        if not isinstance(target, ast.Name):
            return
        if line is None:
            self.names.pop(target.id, None)
        else:
            self.names[target.id] = line


def _sql_arg(call: ast.Call) -> ast.AST | None:
    for kw in call.keywords:
        if kw.arg in _SQL_ARG_NAMES:
            return kw.value
    return call.args[0] if call.args else None


# Per helper: its parameter names, and the hits each parameter (by index) reaches.
_Summary = tuple[list[str], dict[int, list[Hit]]]


def _helper_hits(call: ast.Call, summary: _Summary, taint: _Taint) -> list[Hit]:
    params, per_param = summary
    out: list[Hit] = []
    for i, arg in enumerate(call.args):
        if i in per_param and taint.of(arg)[0]:
            out.extend(per_param[i])
    for kw in call.keywords:
        if kw.arg in params and params.index(kw.arg) in per_param and taint.of(kw.value)[0]:
            out.extend(per_param[params.index(kw.arg)])
    return out


def _template_names(tree: ast.Module) -> set[str]:
    """Local names bound to a template engine's compile call by the imports."""
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module and node.module.split(".")[0] in {
            m.split(".")[0] for m in _TEMPLATE_MODULES
        }:
            for alias in node.names:
                if alias.name in _TEMPLATE_CALLS:
                    names.add(alias.asname or alias.name)
    return names


def _template_call(call: ast.Call, imported: set[str]) -> bool:
    name = _dotted(call.func)
    last = name.rsplit(".", 1)[-1]
    if not name and isinstance(call.func, ast.Attribute):
        last = call.func.attr        # `Environment().from_string(x)`
    if last == "render_template_string":
        return True
    if name in imported or name in ("jinja2.Template", "mako.template.Template", "django.template.Template"):
        return True
    return last == "from_string" and isinstance(call.func, ast.Attribute) and bool(call.args)


def _template_arg(call: ast.Call) -> ast.AST | None:
    if call.args:
        return call.args[0]
    for kw in call.keywords:
        if kw.arg in ("source", "text", "template_string", "template_code"):
            return kw.value
    return None


def _is_literal(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) or (
        isinstance(node, ast.Tuple | ast.List) and all(isinstance(e, ast.Constant) for e in node.elts)
    )


def _formatted_string(node: ast.AST | None, built: set[str]) -> bool:
    """A string assembled at runtime with a non-constant piece: `'..%s' % x`, f'{x}', `.format(x)`, `'a' + x`."""
    if node is None:
        return False
    if isinstance(node, ast.Name):
        return node.id in built
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) and not _is_literal(v.value) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        return isinstance(node.left, ast.Constant) and isinstance(node.left.value, str) and not _is_literal(node.right)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        sides = (node.left, node.right)
        texty = any(isinstance(x, ast.Constant) and isinstance(x.value, str) or _formatted_string(x, built) for x in sides)
        return texty and any(not _is_literal(x) for x in sides)
    if (
        isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format"
        and isinstance(node.func.value, ast.Constant) and isinstance(node.func.value.value, str)
    ):
        return any(not _is_literal(a) for a in (*node.args, *(k.value for k in node.keywords)))
    return False


def _template_hits(tree: ast.Module) -> list[Hit]:
    """
    Template source built at runtime (server-side template injection).

    Request input in the template text is reported as such; template text
    formatted from any other runtime value (an exception message, a database
    field) is reported too, at a lower severity, because whoever controls that
    value controls the template.
    """
    imported = _template_names(tree)
    hits: list[Hit] = []
    scopes = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)]
    for fn in scopes:
        taint = _Taint(_route_params(fn))
        built: set[str] = set()
        nested = {id(n) for d in ast.walk(fn) if d is not fn and isinstance(d, ast.FunctionDef | ast.AsyncFunctionDef)
                  for n in ast.walk(d)}
        nodes = sorted(
            (n for n in ast.walk(fn) if n is not fn and id(n) not in nested),
            key=lambda n: (getattr(n, "lineno", 0), getattr(n, "col_offset", 0)),
        )
        for node in nodes:
            if isinstance(node, ast.Assign):
                is_built = _formatted_string(node.value, built)
                is_tainted = taint.of(node.value)[0]
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        (built.add if is_built else built.discard)(t.id)
                        if is_tainted:
                            taint.bind(t)
                        else:
                            taint.names.discard(t.id)
            elif isinstance(node, ast.Call) and _template_call(node, imported):
                arg = _template_arg(node)
                if arg is None or _is_literal(arg):
                    continue
                tainted, direct = taint.of(arg)
                if tainted:
                    hits.append(Hit("ssti", node.lineno, direct))
                elif _formatted_string(arg, built):
                    hits.append(Hit("ssti_built", node.lineno, False))
    return hits


def _signing_key_target(target: ast.AST) -> bool:
    """`SECRET_KEY`, `app.secret_key`, `app.config['SECRET_KEY']`."""
    if isinstance(target, ast.Name):
        return bool(_SIGNING_KEY_NAME.match(target.id))
    if isinstance(target, ast.Attribute):
        return bool(_SIGNING_KEY_NAME.match(target.attr))
    if isinstance(target, ast.Subscript):
        key = target.slice
        return isinstance(key, ast.Constant) and isinstance(key.value, str) and bool(_SIGNING_KEY_NAME.match(key.value))
    return False


# Flask's documented pattern: a throwaway default, then the real key loaded
# from instance config or the environment, which overrides it.
_CONFIG_OVERRIDE = {"from_pyfile", "from_envvar", "from_prefixed_env", "from_file"}


def _weak_key_hits(tree: ast.Module) -> list[Hit]:
    """A signing key set to a short literal ('secret', 'dev', 'random'): anyone can forge sessions or tokens."""
    hits: list[Hit] = []
    if any(
        isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in _CONFIG_OVERRIDE
        for n in ast.walk(tree)
    ):
        return hits

    def guessable(value: ast.AST | None) -> bool:
        return (
            isinstance(value, ast.Constant) and isinstance(value.value, str | bytes)
            and 0 < len(value.value) <= _GUESSABLE_KEY_MAX
        )

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and guessable(node.value):
            if any(_signing_key_target(t) for t in node.targets):
                hits.append(Hit("weak_key", node.lineno, True))
        elif isinstance(node, ast.AnnAssign) and guessable(node.value) and _signing_key_target(node.target):
            hits.append(Hit("weak_key", node.lineno, True))
        elif isinstance(node, ast.Call):
            # `app.config.update(SECRET_KEY='dev')`, `Flask(...).config.from_mapping(SECRET_KEY='dev')`, dict(SECRET_KEY=...)
            for kw in node.keywords:
                if kw.arg and _SIGNING_KEY_NAME.match(kw.arg) and guessable(kw.value):
                    hits.append(Hit("weak_key", kw.value.lineno, True))
        elif isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values, strict=False):
                if isinstance(k, ast.Constant) and isinstance(k.value, str) and _SIGNING_KEY_NAME.match(k.value) and guessable(v):
                    hits.append(Hit("weak_key", v.lineno, True))
    return hits


def _scan_function(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    seed: set[str] | None = None,
    summaries: dict[str, _Summary] | None = None,
) -> list[Hit]:
    taint = _Taint(_route_params(fn) if seed is None else seed)
    sql = _Sql(taint, _allowlisted(fn))
    body_nodes = [n for n in ast.walk(fn) if n is not fn]
    # Source order, so `x = request.args[...]` taints `x` before `open(x)`.
    body_nodes.sort(key=lambda n: (getattr(n, "lineno", 0), getattr(n, "col_offset", 0)))
    # A nested function is scanned on its own.
    nested = {id(n) for d in body_nodes if isinstance(d, ast.FunctionDef | ast.AsyncFunctionDef)
              for n in ast.walk(d)}
    names = _names_in(fn)
    checks_host = _checks_host(fn)
    checks_path = bool(names & _CONTAINMENT_CHECKS) or any("traversal" in n.lower() for n in names)

    hits: list[Hit] = []
    seen: set[tuple[str, int]] = set()
    unverified: list[int] = []

    def add(hit: Hit) -> None:
        if (hit.kind, hit.line) not in seen:
            seen.add((hit.kind, hit.line))
            hits.append(hit)

    for node in body_nodes:
        if id(node) in nested:
            continue
        if isinstance(node, ast.Assign):
            built = sql.built(node.value)
            for t in node.targets:
                sql.assign(t, built)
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
            if node.value is not None:
                built = sql.built(node.value)
                if built is not None:
                    sql.assign(node.target, built)
                if taint.of(node.value)[0]:
                    taint.bind(node.target)
        elif isinstance(node, ast.For | ast.comprehension):
            if taint.of(node.iter)[0]:
                taint.bind(node.target)
        elif isinstance(node, ast.withitem):
            if node.optional_vars is not None and taint.of(node.context_expr)[0]:
                taint.bind(node.optional_vars)
        elif isinstance(node, ast.Call):
            func = node.func
            # `clauses.append(f"... {q} ...")`: the list now holds the input.
            if (
                isinstance(func, ast.Attribute) and func.attr in _CONTAINER_ADDERS
                and isinstance(func.value, ast.Name)
            ):
                built = None
                for a in node.args:
                    built = built or sql.built(a)
                if built is not None:
                    sql.assign(func.value, built)
                if any(taint.of(a)[0] for a in node.args):
                    taint.bind(func.value)
                continue
            if summaries and isinstance(func, ast.Name) and func.id in summaries:
                for h in _helper_hits(node, summaries[func.id], taint):
                    add(Hit(h.kind, h.line, False))
            if isinstance(func, ast.Attribute) and func.attr in _SQL_SINKS:
                arg = _sql_arg(node)
                line = sql.built(arg)
                if line is None and arg is not None and _is_source(arg):
                    line = node.lineno
                if line is not None:
                    add(Hit("sql", line, True))
                continue
            if _dotted(func) in ("jwt.decode", "jose.jwt.decode"):
                if _jwt_unverified(node):
                    unverified.append(node.lineno)
                continue
            method = _is_http_call(node)
            if method and not checks_host:
                url = _url_arg(node, method)
                tainted, direct = taint.of(url)
                if tainted and not _fixed_host(url, taint):
                    add(Hit("ssrf", node.lineno, direct))
                continue
            name = _dotted(func)
            if not checks_path and (name in _PATH_SINKS or name.rsplit(".", 1)[-1] in ("send_file", "FileResponse")):
                args = [*node.args, *(kw.value for kw in node.keywords if kw.arg in (None, "path", "file", "filename", "path_or_file"))]
                results = [taint.of(a) for a in args]
                if any(t for t, _ in results):
                    line = node.lineno
                    # `send_file(os.path.join(DIR, name))` is one issue: the outer call is reported.
                    if not any(k == "path_traversal" and abs(ln - line) <= 2 for k, ln in seen):
                        add(Hit("path_traversal", line, any(d for _, d in results)))

    if unverified:
        hits.append(Hit("jwt_unverified", unverified[0], True))
    return hits


def _summaries(tree: ast.Module) -> dict[str, _Summary]:
    """For each plain module-level function: which of its parameters reach a sink."""
    out: dict[str, _Summary] = {}
    for fn in tree.body:
        if not isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef) or _route_decorators(fn):
            continue
        params = [a.arg for a in (*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs)]
        per_param: dict[int, list[Hit]] = {}
        for i, param in enumerate(params):
            reached = [h for h in _scan_function(fn, seed={param}) if h.kind != "jwt_unverified"]
            if reached:
                per_param[i] = reached
        if per_param:
            out[fn.name] = (params, per_param)
    return out


# ── IDOR: a record loaded by the ID in the URL, with no ownership check ─────

_AUTH_DECORATOR = re.compile(r"(?i)login_required|auth|jwt_required|token_required|requires?_login|logged_in")
# Routes for staff see every record by design.
_PRIVILEGED = re.compile(r"(?i)admin|staff|superuser|permission|role|owner|group|scope")
_AUTHZ_CALL = re.compile(
    r"(?i)authori[sz]|permission|^can_|^check_|^ensure_|^require|owner|has_access|^assert_|^verify_access"
)
_LOOKUP_CALLS = {
    "execute", "get", "get_or_404", "first_or_404", "one_or_404", "filter", "filter_by", "where",
    "get_object_or_404", "find_one", "find_by_id", "scalar", "scalars",
}
_ID_PARAM = re.compile(r"(?i)(?:^|_)(?:id|pk|uuid)$")
_USER_EXPRS = {"g.user", "current_user", "request.user", "flask_login.current_user", "info.context.user"}


def _call_name(node: ast.Call) -> str:
    return _dotted(node.func).rsplit(".", 1)[-1] or (node.func.attr if isinstance(node.func, ast.Attribute) else "")


def _user_params(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    """FastAPI `user: User = Depends(get_current_user)`."""
    out: set[str] = set()
    args = [*fn.args.args, *fn.args.kwonlyargs]
    defaults = [None] * (len(fn.args.args) - len(fn.args.defaults)) + list(fn.args.defaults) + list(fn.args.kw_defaults)
    for arg, default in zip(args, defaults, strict=False):
        if isinstance(default, ast.Call) and _call_name(default) in ("Depends", "Security"):
            if "user" in ast.unparse(default).lower() or "user" in arg.arg.lower():
                out.add(arg.arg)
    return out


def _mentions_user(node: ast.AST, user_names: set[str]) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Attribute | ast.Name):
            dotted = _dotted(sub)
            if dotted in _USER_EXPRS or dotted in user_names:
                return True
        if isinstance(sub, ast.Subscript) and _dotted(sub.value) == "session":
            if "user" in ast.unparse(sub.slice).lower():
                return True
        if isinstance(sub, ast.Call) and _dotted(sub.func) == "session.get" and sub.args:
            if "user" in ast.unparse(sub.args[0]).lower():
                return True
    return False


def _authorizes(fn: ast.FunctionDef | ast.AsyncFunctionDef, user_names: set[str]) -> bool:
    """The function scopes a query to the caller, compares an owner to them and bails, or calls a checker."""
    for node in ast.walk(fn):
        if isinstance(node, ast.If) and _mentions_user(node.test, user_names):
            if any(isinstance(s, ast.Raise | ast.Return) or (
                isinstance(s, ast.Expr) and isinstance(s.value, ast.Call)
            ) for s in node.body):
                return True
        elif isinstance(node, ast.Assert) and _mentions_user(node.test, user_names):
            return True
        elif isinstance(node, ast.Call):
            name = _call_name(node)
            if name in _LOOKUP_CALLS and _mentions_user(node, user_names):
                return True
            if name and _AUTHZ_CALL.search(name) and not _AUTH_DECORATOR.search(name):
                return True
    return False


def _authenticated(fn: ast.FunctionDef | ast.AsyncFunctionDef, user_names: set[str]) -> bool:
    decorators = [_dotted(d.func if isinstance(d, ast.Call) else d) for d in fn.decorator_list]
    return bool(user_names) or any(_AUTH_DECORATOR.search(d) for d in decorators)


def _privileged(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    decorators = [_dotted(d.func if isinstance(d, ast.Call) else d) for d in fn.decorator_list]
    return any(_PRIVILEGED.search(d) for d in decorators if not _ROUTE_DECORATORS & {d.rsplit(".", 1)[-1]})


def _record_lookup(fn: ast.FunctionDef | ast.AsyncFunctionDef, ids: set[str]) -> tuple[set[str], int] | None:
    """Variables assigned from a DB lookup by a URL ID, and the first such line."""
    records: set[str] = set()
    first = 0
    for node in ast.walk(fn):
        if not isinstance(node, ast.Assign) or not isinstance(node.value, ast.Call | ast.Await):
            continue
        for call in ast.walk(node.value):
            if not isinstance(call, ast.Call) or _call_name(call) not in _LOOKUP_CALLS:
                continue
            args = [*call.args, *(k.value for k in call.keywords)]
            if any(isinstance(n, ast.Name) and n.id in ids for a in args for n in ast.walk(a)):
                records |= {t.id for t in node.targets if isinstance(t, ast.Name)}
                first = node.lineno if not first else min(first, node.lineno)
                break
    return (records, first) if records else None


def _idor_hits(tree: ast.Module) -> list[Hit]:
    """
    A logged-in route that loads a record by the ID in its URL and hands it
    back, with nothing tying the record to the caller. Only reported in a file
    where another logged-in route does check ownership: that is what shows the
    records belong to users, and that this route forgot.
    """
    routes = [
        n for n in ast.walk(tree)
        if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef) and _route_decorators(n)
    ]
    checked = False
    candidates: list[Hit] = []
    for fn in routes:
        users = _user_params(fn)
        if not _authenticated(fn, users) or _privileged(fn):
            continue
        if _authorizes(fn, users):
            checked = True
            continue
        ids = {n for n in _route_rule_params(fn) if _ID_PARAM.search(n)}
        if not ids:
            continue
        found = _record_lookup(fn, ids)
        if not found:
            continue
        records, line = found
        returned = any(
            isinstance(r, ast.Return) and r.value is not None
            and any(isinstance(n, ast.Name) and n.id in records for n in ast.walk(r.value))
            for r in ast.walk(fn)
        )
        if returned:
            candidates.append(Hit("idor", line, False))
    return candidates if checked else []


_LOG_METHODS = {"debug", "info", "warning", "warn", "error", "critical", "exception", "log"}
_SECRET_NAME = re.compile(r"(?i)^(?:\w*_)?(?:password|passwd|pwd|secret|api_?key|private_?key|client_secret)$")
_LOGGER_NAME = re.compile(r"(?i)^(?:_?log|_?logger|logging|\w*_log(?:ger)?)$")


def _secret_ref(node: ast.AST) -> bool:
    name = node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute) else None
    # UPPER_CASE names are constants: a route, a setting's name, an env var's name.
    return bool(name and not name.isupper() and _SECRET_NAME.match(name))


def _logged_secret_hits(tree: ast.Module) -> list[Hit]:
    """`logger.info("admin password: %s", password)`, or the same in an f-string."""
    hits = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr in _LOG_METHODS):
            continue
        owner = _dotted(node.func.value).split(".")[-1]
        if not _LOGGER_NAME.match(owner):
            continue
        args = list(node.args)
        values = args[1:] if args and isinstance(args[0], ast.Constant) else []
        if args and isinstance(args[0], ast.JoinedStr):
            values += [v.value for v in args[0].values if isinstance(v, ast.FormattedValue)]
        if any(_secret_ref(v) for v in values):
            hits.append(Hit("log_secret", node.lineno, True))
    return hits


_UPLOAD_ALLOW = re.compile(r"(?i)allowed_?(?:extensions|file|types)|whitelist|allowlist|\.endswith\(|splitext\([^)]*\)\[1\]\s*(?:not\s+)?in\b|imghdr|mimetypes\.guess|filetype\.|magic\.")


def _upload_hits(tree: ast.Module, text: str) -> list[Hit]:
    """
    A route that saves `request.files[...]` under the client's file name and
    extension, in a module that checks no extension. `secure_filename` strips
    `../`, not `.html`.
    """
    if "request.files" not in text or _UPLOAD_ALLOW.search(text):
        return []
    hits = []
    for fn in ast.walk(tree):
        if not isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef) or not _route_decorators(fn):
            continue
        src = ast.get_source_segment(text, fn) or ""
        if "request.files" not in src or ".filename" not in src:
            continue
        for call in ast.walk(fn):
            if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) and call.func.attr == "save":
                hits.append(Hit("upload", call.lineno, True))
                break
    return hits


def scan_source(text: str) -> list[Hit]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return []
    summaries = _summaries(tree)
    hits: list[Hit] = []
    # Unverified decodes inside a function whose name says it verifies or
    # authenticates: `def insecure_verify(token): jwt.decode(token, verify=False)`
    # is the check itself, not a peek before a real one.
    claimed: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            hits.extend(_scan_function(node, summaries=summaries))
            if _AUTH_FUNCTION.search(node.name):
                claimed.update(
                    sub.lineno for sub in ast.walk(node) if isinstance(sub, ast.Call) and _jwt_unverified(sub)
                )
    hits.extend(_idor_hits(tree))
    hits.extend(_template_hits(tree))
    hits.extend(_weak_key_hits(tree))
    hits.extend(_logged_secret_hits(tree))
    hits.extend(_upload_hits(tree, text))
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
        hits = [h for h in hits if h.kind != "jwt_unverified" or h.line in claimed]
    # The per-function pass reports a function's first unverified decode; a
    # claimed one elsewhere in it is the same issue.
    if claimed:
        hits.extend(Hit("jwt_unverified", line, True) for line in claimed
                    if not any(h.kind == "jwt_unverified" and h.line == line for h in hits))
    # A helper's sink is reached from every route that calls it: report it once.
    unique: dict[tuple[str, int], Hit] = {}
    for h in hits:
        prev = unique.get((h.kind, h.line))
        if prev is None or (h.direct and not prev.direct):
            unique[(h.kind, h.line)] = h
    return sorted(unique.values(), key=lambda h: h.line)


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
    "sql": (
        "VX-PY-SQL", "SQL injection: request input written into the query text", "high", 89,
        "Request input is interpolated into SQL (an f-string, `+`, `%` or `.format`) "
        "instead of being passed as a bound parameter, so a quote in the input ends "
        "the string and the rest runs as SQL: UNION SELECT reads any table.", (
            "Keep the query text fixed and pass values as parameters: "
            "`execute(\"... LIKE ?\", (f\"%{q}%\",))`. Column or sort names cannot be "
            "parameters; check those against a fixed list first."
        ),
    ),
    "idor": (
        "VX-PY-IDOR", "Missing ownership check: record loaded by the ID in the URL", "high", 639,
        "This logged-in route loads a record by the ID in its URL and returns it "
        "without checking it belongs to the caller, while other routes in the same "
        "file do check. Any signed-in user can change the number and read someone "
        "else's record.", (
            "Scope the lookup to the caller (`WHERE id = ? AND user_id = ?`), or "
            "compare the record's owner to the signed-in user and return 404 when they "
            "differ, as the other routes in this file do."
        ),
    ),
    "log_secret": (
        "VX-LOG-SECRET", "Password or secret written to the log", "medium", 532,
        "Logs are kept for months, copied to log services and read by people who "
        "should never see a password: anyone with log access can sign in with it.", (
            "Log that the secret was set, never its value. A one-time bootstrap password "
            "belongs in a file only the operator can read."
        ),
    ),
    "upload": (
        "VX-PY-UPLOAD", "Upload stored with the extension the client chose", "high", 434,
        "The uploaded file is saved under the client's own name and extension, and the "
        "module never checks the extension. An `.html` or `.svg` file served back from "
        "this site runs the uploader's script with the session of whoever opens it. "
        "secure_filename() removes `../`, not the extension.", (
            "Accept only the extensions the feature needs (an ALLOWED_EXTENSIONS set), "
            "store under a generated name, and serve uploads with `as_attachment=True`."
        ),
    ),
    "ssti": (
        "VX-PY-SSTI", "Template injection: request input in the template source", "critical", 1336,
        "The template engine compiles text that contains request input. Template "
        "syntax is code: `{{ config.__class__.__init__.__globals__['os'].popen('id').read() }}` "
        "runs commands on the server.", _TEMPLATE_FIX,
    ),
    "ssti_built": (
        "VX-PY-SSTI", "Template source built from a runtime value", "high", 1336,
        "The template text is formatted from a value at runtime and then compiled. "
        "If any part of that value can be influenced from outside (an error message "
        "that echoes input, a stored field), its `{{ ... }}` runs as template code "
        "on the server.", _TEMPLATE_FIX,
    ),
    "weak_key": (
        "VX-PY-WEAK-KEY", "Signing key is a short, guessable literal", "high", 1391,
        "Session cookies and tokens are signed with this key. A value this short is "
        "found by guessing or a wordlist in seconds (flask-unsign does it offline), "
        "and then anyone can sign a session or token as any user.", (
            "Load the key from the environment or a secret store and make it long and "
            "random: `secrets.token_hex(32)`. Rotate it, since the old value is in git history."
        ),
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
            description=why + ("\n\nRequest input reaches this call." if hit.kind in ("ssrf", "path_traversal") else ""),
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
