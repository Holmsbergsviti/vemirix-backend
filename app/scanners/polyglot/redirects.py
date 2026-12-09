"""
Which redirects can leave the site.

The redirect rules are `tainted`: request input has to reach the call. That is
necessary, not sufficient. Three forms carry input and still cannot send the
user anywhere else, and a scanner that reports them teaches people to mute the
rule:

- **A fixed relative path.** `res.redirect(`/events/${slug}`)` stays on this
  host whatever `slug` is: the literal `/e...` is a path, not a host. The
  literal must reach a character after the slash -- `"/" + next` is still
  reported, because `next = "/evil.test"` makes it `//evil.test`, which a
  browser reads as another host.
- **A fixed absolute URL.** `https://app.example.com/` written in the code, as
  for SSRF.
- **A validated target.** The value went through a function that checks it is
  a same-site path or an allowed host -- the repository's own `safeNext()`,
  `isSafeRedirect()`, or a framework's `url_has_allowed_host_and_scheme`,
  `Url.IsLocalUrl` -- either on the way in (`next = safeNext(req.body.next)`)
  or in a guard just above (`if (!isLocalUrl(next)) return ...`).

A repository function counts as a validator by what its body does, not by its
name: it compares the value's first characters to `/` (and `//`), or parses it
and compares its host or origin, or checks it against an allow-list.
"""
from __future__ import annotations

import re

from app.scanners.polyglot.context import FileContext
from app.scanners.polyglot.flow import FunctionDef, SourceFile, _balanced, _split_args

# What a validator's body does.
_REDIRECT_CHECK = re.compile(
    r"""\.startsWith\(\s*["'`]/{1,2}["'`]|\bstartsWith\(\s*\w+\s*,\s*["']/"""
    r"""|\[\s*0\s*\]\s*[!=]==?\s*["']/|\.charAt\(\s*0\s*\)\s*[!=]==?\s*["']/"""
    r"""|\b(?:strings\.)?HasPrefix\(\s*\w+\s*,\s*"/"|\.start_with\?\(\s*["']/|\bstr_starts_with\(\s*\$\w+\s*,\s*["']/"""
    r"""|\.(?:host|hostname|origin|Host|Authority)\s*(?:[!=]==?|\.Equals\()|\bparse_url\("""
    r"""|(?i:allow(?:ed)?_?(?:hosts?|origins?|domains?|redirects?|list)|whitelist|safe_?hosts?)"""
    r"""|\b(?:url_has_allowed_host_and_scheme|is_safe_url|IsLocalUrl|isLocalUrl|wp_validate_redirect)\b"""
)

# Validators every framework ships, recognised by name wherever they are called.
_KNOWN_VALIDATORS = frozenset({
    "url_has_allowed_host_and_scheme", "is_safe_url", "IsLocalUrl", "isLocalUrl",
    "wp_validate_redirect", "wp_safe_redirect",
})

_FIXED_PATH = re.compile(r"""^[f$@]?["'`]/[\w.~%-]""")
_PHP_LOCATION_PATH = re.compile(r"""^\s*/[\w.~%-]""")
_STATUS = re.compile(r"^(?:\d{3}|http\.Status\w+|HttpStatus\.\w+|StatusCodes\.\w+)$")
_IDENT = re.compile(r"^\$?[A-Za-z_][\w$]*$")


def validators(files: list[SourceFile]) -> frozenset[str]:
    """Names of repository functions whose body checks a redirect target."""
    names = set(_KNOWN_VALIDATORS)
    for src in files:
        for fn in src.defs:
            if _validates(src, fn):
                names.add(fn.name)
    return frozenset(names)


def _validates(src: SourceFile, fn: FunctionDef) -> bool:
    if fn.end - fn.line > 40:
        return False
    body = "\n".join(src.lines[fn.line - 1: fn.end])
    if fn.arrow_expr is not None:
        body = fn.arrow_expr
    return bool(_REDIRECT_CHECK.search(body))


def target(rule_id: str, line: str, match_end: int) -> str | None:
    """The redirect destination argument, as written, or None if unreadable."""
    rest = line[match_end:]
    if rule_id == "VX-PHP-REDIRECT" and re.search(r"Location:\s*$", line[:match_end]):
        return rest                                    # `header('Location: ` + rest
    if rule_id == "VX-JS-REDIRECT" and not line[:match_end].rstrip().endswith("("):
        return rest.strip()                            # `location.href = ` + rest
    if rule_id == "VX-RB-REDIRECT" and not rest.lstrip().startswith("("):
        return rest.strip()                            # `redirect_to url, ...`
    open_at = line.find("(", match_end - 1 if line[match_end - 1: match_end] == "(" else match_end)
    if open_at < 0:
        return None
    close = _balanced(line, open_at)
    args = _split_args(line[open_at + 1: close if close is not None else len(line)])
    if rule_id == "VX-GO-REDIRECT" and line[:match_end].rstrip().endswith("http.Redirect("):
        args = args[2:]                                # http.Redirect(w, r, url, code)
    while len(args) > 1 and _STATUS.match(args[0]):
        args = args[1:]                                # res.redirect(302, url), c.Redirect(code, url)
    return args[0] if args else None


def stays_on_site(
    rule_id: str, arg: str, lineno: int, lines: list[str], ctx: FileContext,
    known: frozenset[str], fixed_host: bool,
) -> bool:
    """The redirect cannot leave the site, whatever request input it carries."""
    arg = arg.strip()
    if fixed_host:
        return True
    if _FIXED_PATH.match(arg) or (rule_id == "VX-PHP-REDIRECT" and _PHP_LOCATION_PATH.match(arg)):
        return True
    call = re.match(r"^(?:[\w$]+\.)*([\w$]+)\s*\(", arg)
    if call and call.group(1) in known:
        return True
    name = arg if _IDENT.match(arg) else None
    if not name:
        return False
    found = ctx.assigned_from(name, lineno)
    if found:
        rhs_call = re.match(r"^\s*(?:await\s+)?(?:[\w$]+\.)*([\w$]+)\s*\(", found[1])
        if rhs_call and rhs_call.group(1) in known:
            return True
    # A guard just above: `if (!isSafe(next)) return res.redirect('/');`
    guard = re.compile(rf"\b(?:{'|'.join(map(re.escape, sorted(known)))})\s*\(\s*{re.escape(name)}\b")
    return any(guard.search(lines[i]) for i in range(max(0, lineno - 4), lineno - 1))
