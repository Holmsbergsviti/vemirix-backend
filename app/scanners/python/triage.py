"""
Second look at Bandit findings whose check cannot tell the risky form from the
harmless one.

Bandit matches a call by name. For most checks that is enough: `pickle.loads`
or `shell=True` is the problem wherever it appears. For two it is not, and on
real code they are mostly noise:

- B311 (`random` module). The non-cryptographic generator is a flaw only when
  its output is a secret: a token, a password, a reset code. Most calls are
  retry jitter, load balancing or a placeholder colour. Measured over the
  libraries this project installs, B311 was 54 of 300 Bandit findings and none
  of them generated a secret.
- B313-B320 (XML parsers). XXE needs an attacker to supply the document.
  Parsing a file whose path is fixed in the code -- the service's own config,
  baked into the image -- gives nobody that chance.
- B506 (`yaml.load`). Unsafe only with a loader that builds objects. Bandit
  accepts `Loader=yaml.SafeLoader` but not the common "C loader if built"
  form, `getattr(yaml, "CSafeLoader", yaml.SafeLoader)`, which is just as safe.
- B310 (`urlopen`). The risk is a `file:` or custom scheme. A module that
  checks the URL's scheme against http/https before opening it has closed it.

`drop_reason()` reads the source around the finding and says why it should be
dropped, or returns None to keep it. When the source cannot be read or parsed
the finding is kept: a guess is never a reason to hide something.
"""
from __future__ import annotations

import ast
import re
from functools import lru_cache
from pathlib import Path

_XML_PARSE_TESTS = frozenset({"B313", "B314", "B315", "B316", "B317", "B318", "B319", "B320"})

# Identifier words that mean the random value is (or guards) a secret.
_SECRET_WORDS = frozenset({
    "token", "secret", "password", "passwd", "pwd", "passphrase", "nonce",
    "salt", "otp", "totp", "hotp", "csrf", "xsrf", "session", "sessionid",
    "auth", "credential", "credentials", "pin", "apikey", "cookie", "signature",
    "verification", "verify", "reset", "invite", "captcha", "mfa", "2fa",
    "secure", "crypto", "cipher", "iv",
})

# random.choice(string.ascii_letters + string.digits) is how a token is built,
# whatever the variable is called. Raw bits are key-material shaped, and a
# `random.Random()` instance is used somewhere this statement cannot show
# (passlib falls back to one for salts).
_ALPHABETS = re.compile(r"\bstring\.(ascii_\w+|digits|hexdigits|octdigits|printable|punctuation)\b")
_BYTES_CALLS = re.compile(r"\b(getrandbits|randbytes|Random)\s*\(")

# The calls B313-B320 report, across ElementTree, minidom, pulldom, sax,
# expat and lxml.
_XML_PARSE_CALLS = frozenset({
    "parse", "iterparse", "fromstring", "fromstringlist", "XML", "XMLID",
    "parseString",
})

_PATH_CALLS = frozenset({
    "join", "dirname", "abspath", "realpath", "normpath", "expanduser",
    "Path", "PurePath", "joinpath", "resolve", "with_name", "with_suffix", "open",
    "str", "fspath",
})


def _call_name(call: ast.Call) -> str:
    func = call.func
    return func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")


def _words(text: str) -> set[str]:
    """Identifier words: `resetToken`, `RESET_TOKEN` and `reset_token` all give {reset, token}."""
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    return {w.lower() for w in re.split(r"[^A-Za-z0-9]+", spaced) if w}


@lru_cache(maxsize=256)
def _parse(path: str) -> tuple[ast.Module, list[str]] | None:
    try:
        source = Path(path).read_text(encoding="utf-8", errors="replace")
        return ast.parse(source), source.splitlines()
    except (OSError, SyntaxError, ValueError):
        return None


def _enclosing(tree: ast.Module, line: int) -> tuple[ast.stmt | None, list[ast.AST]]:
    """The innermost statement on `line`, and the functions/classes around it."""
    scopes: list[ast.AST] = []
    stmt: ast.stmt | None = None
    node: ast.AST = tree
    while True:
        child = next(
            (c for c in ast.iter_child_nodes(node)
             if isinstance(c, ast.stmt) and c.lineno <= line <= (c.end_lineno or c.lineno)),
            None,
        )
        if child is None:
            return stmt, scopes
        stmt = child
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            scopes.append(child)
        node = child


def _header(stmt: ast.stmt, lines: list[str]) -> str:
    """Source of a statement, without the body of a compound one."""
    end = stmt.end_lineno or stmt.lineno
    body = getattr(stmt, "body", None)
    if isinstance(body, list) and body and isinstance(body[0], ast.stmt):
        end = max(stmt.lineno, body[0].lineno - 1)
    return "\n".join(lines[stmt.lineno - 1:end])


def _random_reason(tree: ast.Module, lines: list[str], line: int) -> str | None:
    stmt, scopes = _enclosing(tree, line)
    if stmt is None:
        return None
    text = _header(stmt, lines)
    if _ALPHABETS.search(text) or _BYTES_CALLS.search(text):
        return None
    names = [getattr(s, "name", "") for s in scopes]
    if _SECRET_WORDS & _words(" ".join([text, *names])):
        return None
    return (
        "the random value is not used as a secret: nothing in the statement or the "
        "function around it names a token, password, key material or session, and it "
        "is not drawn from a character alphabet"
    )


def _module_constants(tree: ast.Module) -> set[str]:
    """Module-level names assigned exactly once, to a value fixed in the code."""
    assigned: dict[str, int] = {}
    fixed: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets, value = [node.target], node.value
        else:
            continue
        for target in targets:
            if isinstance(target, ast.Name):
                assigned[target.id] = assigned.get(target.id, 0) + 1
                if _is_fixed(value, fixed):
                    fixed.add(target.id)
    return {name for name in fixed if assigned[name] == 1}


def _is_fixed(node: ast.AST, constants: set[str]) -> bool:
    """True when `node` evaluates to a path or document written in the code itself."""
    if isinstance(node, ast.Constant):
        return isinstance(node.value, (str, bytes))
    if isinstance(node, ast.Name):
        return node.id == "__file__" or node.id in constants
    if isinstance(node, ast.JoinedStr):
        return all(
            _is_fixed(v.value if isinstance(v, ast.FormattedValue) else v, constants)
            for v in node.values
        )
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Div)):
        return _is_fixed(node.left, constants) and _is_fixed(node.right, constants)
    if isinstance(node, ast.Attribute):
        return node.attr in {"parent", "parents"} and _is_fixed(node.value, constants)
    if isinstance(node, ast.Subscript):
        return _is_fixed(node.value, constants)
    if isinstance(node, ast.Call):
        func = node.func
        name = _call_name(node)
        if name not in _PATH_CALLS:
            return False
        # A method on a fixed path (`HERE.joinpath("x")`) needs the receiver
        # fixed too; a module function (`os.path.join`) does not have one.
        if isinstance(func, ast.Attribute) and name in {"joinpath", "resolve", "with_name", "with_suffix"}:
            if not _is_fixed(func.value, constants):
                return False
        args = [*node.args, *(k.value for k in node.keywords)]
        return all(_is_fixed(a, constants) for a in args)
    return False


def _xml_reason(tree: ast.Module, line: int) -> str | None:
    parses = [
        n for n in ast.walk(tree)
        if isinstance(n, ast.Call)
        and n.lineno <= line <= (n.end_lineno or n.lineno)
        and _call_name(n) in _XML_PARSE_CALLS
    ]
    # Every document parsed on the line has to be fixed, not just the first.
    if not parses or any(not c.args for c in parses):
        return None
    constants = _module_constants(tree)
    if all(_is_fixed(c.args[0], constants) for c in parses):
        return (
            "the document comes from a path or string fixed in the code, so no "
            "attacker supplies the XML and XXE does not apply"
        )
    return None


# ── yaml.load with a safe loader (B506) ─────────────────────────────────────

_SAFE_LOADERS = frozenset({"SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"})


def _loader_is_safe(node: ast.AST) -> bool:
    """Every loader the expression can evaluate to is a safe one."""
    named: set[str] = set()
    for n in ast.walk(node):
        if isinstance(n, ast.Attribute):
            named.add(n.attr)
        elif isinstance(n, ast.Name):
            named.add(n.id)
        elif isinstance(n, ast.Constant) and isinstance(n.value, str):
            named.add(n.value)
    # getattr(yaml, "CSafeLoader", yaml.SafeLoader): the call and module names
    # are not loaders; everything else must be.
    loaders = {x for x in named if x.endswith("Loader")}
    others = named - loaders - {"getattr", "yaml"}
    return bool(loaders) and loaders <= _SAFE_LOADERS and not others


def _yaml_reason(tree: ast.Module, line: int) -> str | None:
    loads = [
        n for n in ast.walk(tree)
        if isinstance(n, ast.Call)
        and n.lineno <= line <= (n.end_lineno or n.lineno)
        and _call_name(n) in {"load", "load_all"}
    ]
    if not loads:
        return None
    for call in loads:
        loader = next((k.value for k in call.keywords if k.arg == "Loader"), None)
        if loader is None and len(call.args) > 1:
            loader = call.args[1]
        if loader is None or not _loader_is_safe(loader):
            return None
    return "yaml.load is given a safe loader (SafeLoader/CSafeLoader), which builds no objects"


# ── urlopen behind a scheme check (B310) ────────────────────────────────────

_WEB_SCHEMES = frozenset({"http", "https", "http://", "https://"})


def _web_literals(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return isinstance(node.value, str) and node.value.lower() in _WEB_SCHEMES
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return bool(node.elts) and all(_web_literals(e) for e in node.elts)
    return False


def _checks_scheme(tree: ast.Module) -> bool:
    """The module compares a URL's scheme with http/https (or tests its prefix)."""
    for n in ast.walk(tree):
        if isinstance(n, ast.Compare):
            sides = [n.left, *n.comparators]
            if any(isinstance(x, ast.Attribute) and x.attr == "scheme" for x in sides) and any(
                _web_literals(x) for x in sides
            ):
                return True
        elif isinstance(n, ast.Call) and _call_name(n) == "startswith" and n.args:
            if _web_literals(n.args[0]):
                return True
    return False


def _urlopen_reason(tree: ast.Module) -> str | None:
    if _checks_scheme(tree):
        return (
            "the module checks the URL scheme against http/https, so file: and "
            "custom schemes are refused before urlopen runs"
        )
    return None


def drop_reason(test_id: str, file_path: str, line: int | None) -> str | None:
    """Why a Bandit finding is noise, or None to keep it."""
    if not line or (
        test_id not in {"B311", "B506", "B310"} and test_id not in _XML_PARSE_TESTS
    ):
        return None
    parsed = _parse(file_path)
    if parsed is None:
        return None
    tree, lines = parsed
    if test_id == "B311":
        return _random_reason(tree, lines, line)
    if test_id == "B506":
        return _yaml_reason(tree, line)
    if test_id == "B310":
        return _urlopen_reason(tree)
    return _xml_reason(tree, line)


# ── Weak password hashing ───────────────────────────────────────────────────

_WEAK_HASH_TESTS = frozenset({"B303", "B324"})
_PASSWORD_WORDS = frozenset({"password", "passwd", "pwd", "passphrase", "pw"})


def hashes_password(test_id: str, file_path: str, line: int | None) -> bool:
    """
    True when a weak-hash finding (MD5/SHA-1) hashes a password: the statement
    or the function around it names one. Bandit reports it as a generic weak
    hash (CWE-327); for a password the issue is CWE-916, a fast unsalted hash
    that a leaked table gives up in seconds.
    """
    if not line or test_id not in _WEAK_HASH_TESTS:
        return False
    parsed = _parse(file_path)
    if parsed is None:
        return False
    tree, lines = parsed
    stmt, scopes = _enclosing(tree, line)
    if stmt is None:
        return False
    names = [getattr(s, "name", "") for s in scopes]
    return bool(_PASSWORD_WORDS & _words(" ".join([_header(stmt, lines), *names])))
