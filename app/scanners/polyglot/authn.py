"""
Authentication mistakes that live in how code is put together, not on one line.

- **Passwords and reset tokens through a fast digest.** MD5 or SHA-1 as such is
  not a finding (cache keys, ETags and file checksums use them correctly). It is
  one when the value is a password, or a password-reset token derived from
  something guessable such as the email address. Three ways to know: the digest
  line or its neighbours name a password or a reset; the function doing it is
  called something like `hashPassword`; or it is a small helper (`Md5Sum`,
  `hashMe`) that some call site hands a password.
- **Sessions read from an unsigned cookie.** A cookie that is only base64-encoded
  JSON (`{"username": "admin"}`) is a claim the browser makes about itself: edit
  it and you are someone else. Reading the user from such a cookie with no
  signature or decryption step in between is the bug.
- **CORS that reflects any origin with credentials.** `AllowAnyOrigin()` with
  `AllowCredentials()` (ASP.NET Core), or `origin: true` / `'*'` with
  `credentials: true` (Express `cors`), lets any web page read authenticated
  responses as the signed-in user.
"""
from __future__ import annotations

import re
from collections.abc import Callable

from app.scanners.base import RawFinding
from app.scanners.polyglot.context import is_comment
from app.scanners.polyglot.flow import FunctionDef, SourceFile

# ── Fast digests for passwords ─────────────────────────────────────────────

_FAST_DIGEST: dict[str, re.Pattern[str]] = {
    "go": re.compile(r"\b(?:md5|sha1)\.(?:New|Sum)\s*\("),
    "java": re.compile(
        r"\bMessageDigest\.getInstance\s*\(\s*\"(?:MD5|MD2|SHA-?1|SHA)\"|\bDigestUtils\.(?:md5|sha1|sha)(?:Hex)?\s*\("
        r"|\bHashing\.(?:md5|sha1)\s*\("
    ),
    "csharp": re.compile(
        r"\b(?:MD5|SHA1)\.(?:Create|HashData)\s*\(|\bnew\s+(?:MD5CryptoServiceProvider|SHA1CryptoServiceProvider|SHA1Managed)\s*\("
    ),
    "ruby": re.compile(r"\b(?:OpenSSL::)?Digest::(?:MD5|SHA1)\b|\bOpenSSL::Digest\.new\s*\(\s*['\"](?:md5|sha1)['\"]"),
    "javascript": re.compile(r"\bcreateHash\s*\(\s*['\"](?:md5|sha1)['\"]|\b(?:md5|sha1)\s*\(\s*\w*(?i:pass)"),
}
# `password`, `adminpass`, `passwordResetRequest`, `pwd`; not `passport` or `compass`.
# A reset only with what it makes (`reset_token`): `md.reset()` is MessageDigest's own.
_PASSWORD = re.compile(r"(?i:pass(?:word|wd|phrase)?|pwd)(?![a-z])|(?i:reset[_-]?(?:token|key|code|hash|link|url))")
# Function names: `generate_token(id, email)` making a token from a digest counts too.
_SECRET_FUNCTION = re.compile(r"(?i:password|passwd|pwd|token|reset)|(?i:pass)(?![a-z])")
_NEAR = 2
# A helper that hashes (`Md5Sum`, `hashMe`, `digest`), not any function that
# happens to compute a digest on the way (`perform` building a cache key).
_HASH_HELPER = re.compile(r"(?i)hash|md5|sha1?|digest|crypt|encod")
# The team already looked and decided (`#pragma warning disable CA5350 //
# SchedulesDirect is always SHA1`, `// nosec`, `# noqa`).
_SUPPRESSED = re.compile(r"(?i)#pragma\s+warning\s+disable\s+CA53\d\d|\bnosec\b|\bnoqa\b|NOSONAR|SuppressMessage")
_HELPER_MAX_LINES = 25


def _enclosing(src: SourceFile, lineno: int) -> FunctionDef | None:
    best = None
    for fn in src.defs:
        if fn.line <= lineno <= fn.end and (best is None or fn.line >= best.line):
            best = fn
    return best


def _code(line: str, language: str) -> str:
    return "" if is_comment(line, language) else line


def weak_password_hash(files: list[SourceFile], make: Callable[..., RawFinding]) -> list[RawFinding]:
    out: list[RawFinding] = []
    by_language: dict[str, list[SourceFile]] = {}
    for src in files:
        by_language.setdefault(src.language, []).append(src)
    for src in files:
        digest = _FAST_DIGEST.get(src.language)
        if digest is None:
            continue
        for i, line in enumerate(src.lines):
            if not digest.search(line) or is_comment(line, src.language):
                continue
            lineno = i + 1
            if any(_SUPPRESSED.search(x) for x in src.lines[max(0, i - _NEAR): i + 1]):
                continue
            near = " ".join(_code(x, src.language) for x in src.lines[max(0, i - _NEAR): i + _NEAR + 1])
            fn = _enclosing(src, lineno)
            why = None
            if _PASSWORD.search(near):
                why = "the value being hashed is a password or a password-reset token"
            elif fn and _SECRET_FUNCTION.search(fn.name):
                why = f"it runs inside `{fn.name}()`"
            elif fn and fn.end - fn.line <= _HELPER_MAX_LINES and _HASH_HELPER.search(fn.name):
                call = re.compile(rf"(?<![\w$]){re.escape(fn.name)}\s*\(([^)\n]*)")
                for other in by_language[src.language]:
                    hit = next(
                        (
                            (other.rel, n)
                            for n, text in enumerate(other.lines, start=1)
                            if not (other is src and fn.line <= n <= fn.end)
                            for m in call.finditer(_code(text, other.language))
                            if _PASSWORD.search(m.group(1))
                        ),
                        None,
                    )
                    if hit:
                        why = f"`{fn.name}()` is called with a password at {hit[0]}:{hit[1]}"
                        break
            if not why:
                continue
            out.append(make(
                rule_id="VX-WEAK-PASSWORD-HASH",
                title="Password or reset token derived with a fast digest",
                severity="high", cwe=916, rel=src.rel, line=lineno, evidence=line,
                description=(
                    f"MD5 and SHA-1 are built to be fast: a leaked table of such hashes is cracked "
                    f"in hours, and a reset token made from a known value (an email address) can be "
                    f"computed by anyone. Here {why}."
                ),
                fix=(
                    "Hash passwords with a slow, salted function (bcrypt, scrypt, Argon2, PBKDF2). "
                    "Make reset tokens from a secure random generator and store only their hash."
                ),
                language=src.language,
            ))
    return out


# ── Unsigned cookie sessions ───────────────────────────────────────────────

_COOKIE_READ = re.compile(
    r"\b(?:request|req|Request|HttpContext\.Request|ctx|c|r)\s*\.\s*(?:cookies|Cookies)\b"
    r"|\b(?:cookies|COOKIES)\s*(?:\.get\s*\(|\[)|\bgetCookies\s*\(|\$_COOKIE\b|\.Cookie\s*\(",
)
_BASE64_DECODE = re.compile(
    r"\bb64decode\s*\(|\burlsafe_b64decode\s*\(|\bFromBase64String\s*\(|\bBase64\.(?:decode64|urlsafe_decode64|strict_decode64)\b"
    r"|\bBase64\.getDecoder\s*\(|\batob\s*\(|['\"]base64['\"]\s*\)|\bbase64_decode\s*\(|\bbase64\.\w+Encoding\.DecodeString\s*\("
)
_JSON_PARSE = re.compile(
    r"\bjson\.loads?\s*\(|\bJObject\.Parse\s*\(|\bJsonConvert\.DeserializeObject\b|\bJsonSerializer\.Deserialize\b"
    r"|\bJSON\.parse\s*\(|\bjson\.Unmarshal\s*\(|\bjson_decode\s*\(|\bObjectMapper\b|\breadValue\s*\("
)
_VERIFIED = re.compile(
    r"(?i)hmac|verify|signature|signed|unsign|decrypt|fernet|jwt|itsdangerous|serializer\.loads|unprotect"
    r"|DataProtect|MessageVerifier|compare_digest|timingSafeEqual|ConstantTimeCompare|secure_compare"
)
_IDENTITY = re.compile(r"(?i)user|auth|session|role|admin|login|account|identity|principal")
_WINDOW = 12


def unsigned_cookie_sessions(rel: str, lines: list[str], language: str) -> list[tuple[int, str]]:
    """(line, evidence) where a cookie's base64 JSON is parsed without a signature check."""
    found: list[tuple[int, str]] = []
    reported: set[int] = set()
    for i, line in enumerate(lines):
        if not _COOKIE_READ.search(line) or is_comment(line, language):
            continue
        window = lines[i: i + _WINDOW]
        text = "\n".join(window)
        if not _BASE64_DECODE.search(text) or _VERIFIED.search(text) or not _IDENTITY.search(text):
            continue
        for j, candidate in enumerate(window):
            if _JSON_PARSE.search(candidate) and not is_comment(candidate, language):
                lineno = i + j + 1
                if lineno not in reported:
                    reported.add(lineno)
                    found.append((lineno, candidate))
                break
    return found


UNSIGNED_COOKIE = {
    "rule_id": "VX-UNSIGNED-COOKIE-SESSION",
    "title": "Identity read from an unsigned cookie",
    "cwe": 565,
    "description": (
        "The cookie is base64-encoded JSON and nothing checks a signature before the user it "
        "names is trusted. Base64 is an encoding, not protection: anyone can decode the cookie, "
        "change the user name or id, encode it again and be signed in as that user."
    ),
    "fix": (
        "Use the framework's signed or encrypted session (Flask session, ASP.NET Core Data "
        "Protection, express-session), or sign the value with an HMAC and verify it before use."
    ),
}


def cookie_sessions(files: list[SourceFile], make: Callable[..., RawFinding]) -> list[RawFinding]:
    out: list[RawFinding] = []
    for src in files:
        for lineno, evidence in unsigned_cookie_sessions(src.rel, src.lines, src.language):
            out.append(make(
                rule_id=UNSIGNED_COOKIE["rule_id"], title=UNSIGNED_COOKIE["title"], severity="high",
                cwe=UNSIGNED_COOKIE["cwe"], rel=src.rel, line=lineno, evidence=evidence,
                description=UNSIGNED_COOKIE["description"], fix=UNSIGNED_COOKIE["fix"], language=src.language,
            ))
    return out


# ── CORS with credentials for any origin ───────────────────────────────────

_ANY_ORIGIN: dict[str, re.Pattern[str]] = {
    "csharp": re.compile(r"\.AllowAnyOrigin\s*\(\s*\)|\.SetIsOriginAllowed\s*\(\s*\w+\s*=>\s*true\s*\)"),
    "javascript": re.compile(r"\borigin\s*:\s*(?:true\b|['\"]\*['\"])"),
}
_CREDENTIALS: dict[str, re.Pattern[str]] = {
    "csharp": re.compile(r"\.AllowCredentials\s*\(\s*\)"),
    "javascript": re.compile(r"\bcredentials\s*:\s*true\b"),
}


_OPEN, _CLOSE = "({[", ")}]"


def _enclosing_span(text: str, pos: int) -> tuple[int, int]:
    """
    Character span of the statement or literal around `pos`: back to the
    nearest unmatched opener or `;`, forward to the nearest unmatched closer or
    `;`. `AllowAnyOrigin()` in an `if` block is not paired with
    `AllowCredentials()` in the `else`; options inside one `cors({...})` are.
    """
    depth, start = 0, 0
    for k in range(pos - 1, -1, -1):
        c = text[k]
        if c in _CLOSE:
            depth += 1
        elif c in _OPEN:
            if depth == 0:
                start = k + 1
                break
            depth -= 1
        elif c == ";" and depth == 0:
            start = k + 1
            break
    depth, stop = 0, len(text)
    for k in range(pos, len(text)):
        c = text[k]
        if c in _OPEN:
            depth += 1
        elif c in _CLOSE:
            if depth == 0:
                stop = k
                break
            depth -= 1
        elif c == ";" and depth == 0:
            stop = k
            break
    return start, stop


def permissive_cors(files: list[SourceFile], make: Callable[..., RawFinding]) -> list[RawFinding]:
    out: list[RawFinding] = []
    for src in files:
        reported: set[int] = set()
        anyo, cred = _ANY_ORIGIN.get(src.language), _CREDENTIALS.get(src.language)
        if anyo is None or cred is None:
            continue
        text = "\n".join(src.lines)
        for m in anyo.finditer(text):
            line_at = text.count("\n", 0, m.start())
            if is_comment(src.lines[line_at], src.language):
                continue
            first, last = _enclosing_span(text, m.start())
            for c in cred.finditer(text, first, last):
                j = text.count("\n", 0, c.start())
                if not is_comment(src.lines[j], src.language):
                    if j in reported:
                        break
                    reported.add(j)
                    out.append(make(
                        rule_id="VX-CORS-CREDENTIALS", title="Any origin may make credentialed requests",
                        severity="high", cwe=942, rel=src.rel, line=j + 1, evidence=src.lines[j],
                        description=(
                            "The CORS policy accepts every origin and also allows credentials. Any web "
                            "page a signed-in user visits can then call this API with their cookies and "
                            "read the answers: their data, CSRF tokens, anything the API returns."
                        ),
                        fix="List the origins that may call the API (WithOrigins / origin: [...]).",
                        language=src.language, category="configuration",
                    ))
                    break
    return out
