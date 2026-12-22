"""
Static analysis rules for JavaScript/TypeScript, Go, Java, Ruby, PHP and C#.

Every rule is a sink -- the call where a bad value does damage -- plus a
condition on what reaches it:

- ``always``  the sink is wrong whatever reaches it (TLS verification off,
              BinaryFormatter, a JWT `none` algorithm).
- ``spliced`` the sink is wrong when a non-constant value is spliced into its
              string (SQL text). Request input passed alongside, as a bound
              parameter, does not count: that is the fix.
- ``dynamic`` as spliced, but request input anywhere on the line also counts
              (shell commands, eval: there is no safe parameter slot).
- ``tainted`` the sink is fine with the service's own values and wrong with
              the customer's (SSRF, path traversal, open redirect, XSS).

What is left out matters as much as what is in. There is no rule for importing
a module, for MD5 as such, or for a container binding 0.0.0.0: the Python
corpus already showed those are noise that teaches people to mute the tool.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    id: str
    languages: frozenset[str]
    name: str
    pattern: re.Pattern[str]
    severity: str
    cwe: int
    why: str
    fix: str
    when: str = "always"                     # always | spliced | dynamic | tainted
    tainted_severity: str | None = None      # raised severity when request input reaches it
    unless: re.Pattern[str] | None = None    # safe form on the same line
    file_unless: re.Pattern[str] | None = None  # mitigation anywhere in the file
    category: str = "sast"
    confidence: str = "medium"
    first_arg: bool = False                  # judge only the call's first argument
    paths: re.Pattern[str] | None = None     # only files whose path matches (views, templates)


JS = frozenset({"javascript"})
GO = frozenset({"go"})
JAVA = frozenset({"java"})
RUBY = frozenset({"ruby"})
PHP = frozenset({"php"})
CS = frozenset({"csharp"})
ALL = JS | GO | JAVA | RUBY | PHP | CS

_SQL_PARAMETERISE = (
    "Pass values as bound parameters (`?`, `$1`, `:name`, `@p`) and keep the "
    "query text constant. Escaping by hand is not a substitute."
)
_PATH_FIX = (
    "Resolve the path, then check it is still inside the intended directory; "
    "or reduce the input to a bare file name (basename) and reject anything else."
)
_SSRF_FIX = (
    "Do not fetch customer-supplied URLs from inside the network. If the feature "
    "needs it, allow-list hosts, resolve and reject private, loopback and "
    "link-local addresses (169.254.169.254 above all), and disable redirects."
)
_REDIRECT_FIX = "Redirect only to relative paths or an allow-list of hosts."

# Upper or lower case, as SQL is written; never Title Case, which is English
# ("Insert into post", "Select a file from your computer").
_SQL_LITERAL = (
    r"""["'`]\s*(?:SELECT\b[^"'`]*\b(?i:from)\b|INSERT\s+(?i:into)\b|UPDATE\s+[\w.\[\]"`$>{}-]+\s+(?i:set)\b|DELETE\s+(?i:from)\b)"""
    r"""|["'`]\s*(?:select\b[^"'`]*\bfrom\b|insert\s+into\b|update\s+[\w.\[\]"`$>{}-]+\s+set\b|delete\s+from\b)"""
    r"""|["'`][^"'`]*\b(?:WHERE|ORDER\s+BY|VALUES)\b"""
)


def _r(pattern: str, flags: int = 0) -> re.Pattern[str]:
    return re.compile(pattern, flags)


RULES: tuple[Rule, ...] = (
    # ── Every language ──────────────────────────────────────────────────────
    Rule(
        "VX-SQL", ALL, "SQL built from strings",
        _r(_SQL_LITERAL), "medium", 89,
        "A query assembled by concatenation or interpolation lets whoever controls "
        "the spliced value rewrite the query.",
        _SQL_PARAMETERISE, when="spliced", tainted_severity="high",
    ),
    Rule(
        "VX-SQL-RAW", ALL, "SQL text taken from request input",
        _r(r"(?:\.(?:raw|query|unsafe|\$queryRawUnsafe|\$executeRawUnsafe|Query|QueryRow|Exec|QueryContext"
           r"|QueryRowContext|ExecContext|executeQuery|executeUpdate|execute|prepareStatement|createQuery"
           r"|createNativeQuery|find_by_sql|exec_query|FromSqlRaw|ExecuteSqlRaw)|->(?:query|exec|prepare)"
           r"|\bnew\s+SqlCommand|\b(?:mysqli_query|pg_query))"
           r"\s*\(\s*(?:ctx\s*,\s*|\$(?:conn\w*|link|con|db|dbh|mysqli|connection|pdo)\s*,\s*)?(?P<arg>\$?[A-Za-z_][\w.]*(?:\[[^\]]*\])?)\s*[,)]"),
        "high", 89,
        "The whole query text comes from the request: whoever sends it chooses the "
        "query.",
        "Never accept SQL from a client. Expose named filters and build the query "
        "from constants with bound parameters.", when="tainted",
        # `stmt, _ := db.Prepare(q)` then `stmt.QueryRow(name, pass)`: every
        # argument of a prepared statement's Exec/Query is a bound parameter.
        unless=_r(r"\b\w*(?:[sS]tmt|[sS]tatement)\w*\s*\.\s*(?:Exec|Query|QueryRow)(?:Context)?\s*\("),
    ),
    Rule(
        "VX-XPATH", ALL, "XPath query built from strings",
        _r(r"""["'](?:/{1,2}[\w:*-]+)+\[[^"'\]]*=\s*'?["']\s*(?:\+|\.|\)|,)"""),
        "medium", 643,
        "An XPath predicate assembled from input lets `' or '1'='1` rewrite it: a "
        "login checked against an XML user list accepts any password.",
        "Bind values as XPath variables (XPathVariableResolver, $name) or reject "
        "anything but the expected characters before building the expression.",
        when="spliced", tainted_severity="high",
    ),
    Rule(
        "VX-REFLECT", JAVA | CS, "Class chosen by request input",
        _r(r"\bClass\.forName\s*\(|\bType\.GetType\s*\(|\bActivator\.CreateInstance\s*\(\s*(?!typeof)|\bAssembly\.Load(?:From)?\s*\("),
        "high", 470,
        "The request names the class to load or build. Any type on the classpath "
        "becomes reachable, including ones whose constructors or setters run "
        "commands (the same gadgets that make deserialization exploitable).",
        "Map the input onto an allow-list of known types.", when="tainted",
    ),

    Rule(
        "VX-JWT-ALG-HEADER", ALL, "JWT checked with the algorithm the token names",
        _r(r"(?:[(,]\s*|\balgorithms?\s*[:=]\s*\[?\s*|\bgetInstance\s*\(\s*)(?:[\w$]+\.)?\$?(?:\w*(?:[Hh]eader|[Hh]dr|HEADER)\w*|(?:jwt|token|jws)?[Hh]ead)"
           r"(?:\.alg\b|\[\s*['\"]alg['\"]\s*\]|->alg\b|\.get\(\s*['\"]alg['\"]\s*\))(?!\s*(?:[!=]==?|\.(?:equals|Equals)\b|\bin\b))"),
        "critical", 347,
        "The header is part of the token, so the attacker picks the algorithm used to "
        "check it: `none` or an unknown name can yield an empty expected signature that "
        "an empty signature matches, and `HS256` against an RSA public key verifies a "
        "token anyone can sign. Either way, anyone can be anyone.",
        "Fix the algorithm on the server and reject tokens whose header names a "
        "different one; better, verify with a maintained library (jsonwebtoken, jose) "
        "and pass `algorithms: ['HS256']`.",
        confidence="high",
    ),

    Rule(
        "VX-SSTI", ALL, "Template source built at runtime",
        _r(
            # JS: EJS, Pug, Handlebars, Nunjucks, lodash/underscore, doT
            r"\b(?:ejs\.render|pug\.(?:render|compile)|jade\.(?:render|compile)|Handlebars\.compile|handlebars\.compile"
            r"|nunjucks\.renderString|_\.template|doT\.template)\s*\("
            # Ruby: ERB, Slim, Haml from a string; Rails `render inline:`
            r"|\bERB\.new\s*\(|\bSlim::Template\.new\s*\{|\bHaml::(?:Engine|Template)\.new\s*\(|\brender\s*\(?\s*inline:"
            # PHP: Twig createTemplate, Smarty string: resources
            r"|->createTemplate\s*\(|->(?:fetch|display)\s*\(\s*['\"](?:string|eval):"
            # Java: Velocity, FreeMarker from a reader, SpEL expressions
            r"|\bVelocity\.evaluate\s*\(|\.evaluate\s*\(\s*\w+\s*,\s*\w+\s*,\s*\"[^\"]*\"\s*,|\bnew\s+Template\s*\([^;]*\bnew\s+StringReader\s*\("
            r"|\.parseExpression\s*\("
            # Go: text/template and html/template parsing a string
            r"|\btemplate\.New\s*\([^)]*\)\.Parse\s*\(|\.Parse\s*\(\s*(?:fmt\.Sprintf|\w+\s*\+)"
            # C#: RazorEngine
            r"|\bRazor\.Parse\s*\(|\bEngine\.Razor\.RunCompile\s*\("
        ),
        "high", 1336,
        "Template syntax is code. When the template text itself is assembled from "
        "a runtime value, whoever controls that value writes template expressions "
        "that run on the server (`<%= process.mainModule.require('child_process')"
        ".execSync('id') %>` in EJS, `${T(java.lang.Runtime).getRuntime().exec('id')}` "
        "in SpEL).",
        "Keep template source fixed (a file or a constant) and pass values in as "
        "variables; the engine then escapes them instead of compiling them.",
        when="dynamic", tainted_severity="critical", first_arg=True,
    ),
    # ── JavaScript / TypeScript ─────────────────────────────────────────────
    Rule(
        "VX-JS-CMD", JS, "Shell command built from strings",
        _r(r"(?:\b(?:child_process|childProcess|cp)\.|(?<![\w.$]))(?:exec|execSync)\s*\("),
        "high", 78,
        "exec() runs its argument through /bin/sh, so any spliced value can add "
        "commands of its own.",
        "Use execFile()/spawn() with an argument array and no shell.", when="dynamic",
    ),
    Rule(
        "VX-JS-EVAL", JS, "Code evaluated from a non-literal string",
        _r(r"(?<![\w.$])eval\s*\(|\bnew\s+Function\s*\("),
        "high", 95,
        "eval and new Function compile whatever string reaches them into code.",
        "Parse data with JSON.parse; never compile strings into code.", when="dynamic",
    ),
    Rule(
        "VX-JS-TLS", JS, "TLS certificate verification disabled",
        _r(r"\brejectUnauthorized\s*:\s*false\b|NODE_TLS_REJECT_UNAUTHORIZED\W+['\"]?0"),
        "high", 295,
        "Without verification any machine on the path can impersonate the server "
        "and read or alter the traffic.",
        "Leave verification on; to trust a private CA, pass it via the `ca` option.",
        category="configuration", confidence="high",
    ),
    Rule(
        "VX-JS-SSRF", JS, "Outbound request to a customer-supplied URL",
        _r(r"\b(?:fetch|axios(?:\.(?:get|post|put|patch|delete|head|request))?|got(?:\.\w+)?|needle(?:\.\w+)?|https?\.(?:get|request)|superagent\.\w+)\s*\("),
        "high", 918,
        "The server fetches whatever address the customer names, including internal "
        "services and the cloud metadata endpoint.",
        _SSRF_FIX, when="tainted",
    ),
    Rule(
        "VX-JS-PATH", JS, "File path built from request input",
        _r(r"\b(?:fs(?:\.promises)?\.(?:readFile|readFileSync|createReadStream|createWriteStream|writeFile|writeFileSync|appendFile|unlink|unlinkSync|rm|readdir|open|stat)|res\.(?:sendFile|download)|path\.(?:join|resolve))\s*\("),
        "high", 22,
        "`../` sequences or an absolute path in the input escape the intended "
        "directory.",
        _PATH_FIX, when="tainted", unless=_r(r"\bbasename\s*\(|\broot\s*:"),
    ),
    Rule(
        "VX-JS-NOSQL", JS, "Request object used directly as a database query",
        _r(r"\.(?:find|findOne|findOneAndUpdate|findOneAndDelete|updateOne|updateMany|deleteOne|deleteMany|countDocuments)\s*\(\s*req\.(?:body|query)\s*[,)]"),
        "high", 943,
        "A JSON body can carry operators such as {\"$ne\": null}, turning an equality "
        "check into a match-anything query.",
        "Build the filter from named, type-checked fields; reject objects where a "
        "string is expected.",
    ),
    Rule(
        "VX-JS-NOSQL-WHERE", JS, "MongoDB $where built from strings",
        _r(r"""['"]?\$where['"]?\s*:\s*(?:`|["']|\w)"""),
        "medium", 943,
        "$where runs its string as JavaScript inside the database. Spliced input "
        "can rewrite the condition (`1'; return true; '`) or loop forever.",
        "Use ordinary query operators ({ stocks: { $gt: n } }) with a parsed, "
        "range-checked number; $where is rarely needed.",
        when="spliced", tainted_severity="high",
    ),
    Rule(
        "VX-JS-AUTOESCAPE-OFF", JS, "Template auto-escaping switched off",
        _r(r"\bautoescape\s*:\s*false\b|\bnoEscape\s*:\s*true\b"),
        "medium", 79,
        "With escaping off, every value a template prints is raw HTML: any field "
        "a user can set (a name, a comment) becomes stored XSS.",
        "Leave auto-escaping on and mark the few trusted HTML values as safe one "
        "by one.",
        category="configuration", confidence="high",
    ),
    Rule(
        "VX-JS-XSS", JS, "Request input written into HTML",
        _r(r"\.(?:innerHTML|outerHTML)\s*\+?=|\bdocument\.write(?:ln)?\s*\(|\bres\.send\s*\("),
        "high", 79,
        "Input rendered as HTML runs as script in the victim's browser.",
        "Use textContent, a template engine that escapes by default, or res.json().",
        when="tainted", unless=_r(r"\b(?:DOMPurify|sanitize\w*|escape\w*|encodeURIComponent)\s*\(|\.textContent\b"),
    ),
    Rule(
        "VX-JS-REDIRECT", JS, "Redirect to a customer-supplied location",
        _r(r"\bres\.redirect\s*\(|\b(?:window|document)\.location(?:\.href)?\s*=(?!=)|\blocation\.href\s*=(?!=)"),
        "medium", 601,
        "An open redirect lends the service's domain to phishing links.",
        _REDIRECT_FIX, when="tainted",
    ),
    Rule(
        "VX-JS-WEAK-SECRET", JS, "Signing secret is a short, guessable literal",
        _r(
            r"\bjwt\.(?:sign|verify)\s*\([^,()]+,\s*['\"`][^'\"`]{1,15}['\"`]"
            r"|\b(?:secret|secretOrKey|\w*Secret|secretOrPrivateKey)\s*:\s*['\"`][^'\"`$]{1,15}['\"`]"
            # A placeholder nobody replaced: `cookieSecret: "session_cookie_secret_key_here"`.
            r"|\b(?:secret|\w*Secret|SECRET)\s*[:=]\s*['\"`][^'\"`$]*(?i:_here\b|change_?me|your[_-]|replace_?me|placeholder)[^'\"`$]*['\"`]"
            r"|\bcookieParser\s*\(\s*['\"`][^'\"`]{1,15}['\"`]"
        ),
        "high", 1391,
        "Sessions or tokens are signed with this value. A secret this short is "
        "guessed or brute-forced offline in seconds, and then anyone can sign a "
        "session or token as any user ('keyboard cat' and 'secret' are in every wordlist).",
        "Read the secret from the environment (process.env.SESSION_SECRET) and make "
        "it long and random: crypto.randomBytes(32).toString('hex'). Rotate it.",
        confidence="high",
    ),
    Rule(
        "VX-JS-JWT-NONE", JS, "JWT verification accepts the `none` algorithm",
        _r(r"\balgorithms\s*:\s*\[[^\]]*['\"]none['\"]"),
        "critical", 347,
        "With `none` allowed, an unsigned token passes verification: anyone can "
        "claim to be anyone.",
        "List only the algorithm the issuer signs with, e.g. ['RS256'].",
        confidence="high",
    ),
    Rule(
        "VX-JS-JWT-KEYALG", JS, "JWT verified with a public key but no algorithm list",
        _r(r"\bjwt\.verify\s*\(\s*[^,]+,\s*[\w.$\[\]'\"]*(?i:public|pub_?key|\bcert|\.pem|jwks)"),
        "high", 347,
        "Without `algorithms`, the token's own header picks how it is checked. A "
        "token marked HS256 is then verified as an HMAC keyed with the public key, "
        "which anyone can download: algorithm confusion, a forged token for any user.",
        "Pass the issuer's algorithm explicitly: jwt.verify(token, publicKey, { algorithms: ['RS256'] }).",
        unless=_r(r"\balgorithms\s*:"), confidence="high",
    ),
    Rule(
        "VX-JS-JWT-MIXED", JS, "JWT verification accepts both HMAC and public-key algorithms",
        _r(r"\balgorithms\s*:\s*\[[^\]]*['\"]HS\d{3}['\"][^\]]*['\"](?:RS|ES|PS)\d{3}['\"]"
           r"|\balgorithms\s*:\s*\[[^\]]*['\"](?:RS|ES|PS)\d{3}['\"][^\]]*['\"]HS\d{3}['\"]"),
        "high", 347,
        "With HS256 and RS256 both allowed, a token signed with HMAC under the public "
        "key -- which is public -- verifies: algorithm confusion.",
        "Allow the single algorithm the issuer uses, and keep HMAC secrets and public "
        "keys in separate verifiers.",
        confidence="high",
    ),
    Rule(
        "VX-JS-MASS", JS, "Request body copied wholesale into a record",
        _r(r"\bObject\.(?:keys|entries)\s*\(\s*(?:req(?:uest)?|ctx\.request)\.body\s*\)(?!\s*\.length)"
           r"|\bfor\s*\(\s*(?:const|let|var)\s+\w+\s+in\s+(?:req(?:uest)?|ctx\.request)\.body\s*\)"
           r"|\bObject\.assign\s*\(\s*(?!\{\s*\}\s*,)[\w.$]+\s*,\s*(?:req(?:uest)?|ctx\.request)\.body\s*\)"
           r"|\.(?:create|update|insert|build|upsert|set|findByIdAndUpdate|findOneAndUpdate|updateOne|updateMany|bulkCreate|merge)"
           r"\s*\(\s*(?:[\w.$]+\s*,\s*)?(?:\{\s*\.\.\.)?(?:req(?:uest)?|ctx\.request)\.body\s*[,)}]"
           r"|\bnew\s+[A-Z]\w*\s*\(\s*(?:req(?:uest)?|ctx\.request)\.body\s*\)"),
        "high", 915,
        "Every field the client sends becomes a column write, including the ones the "
        "form never shows -- `role`, `is_admin`, `credit`, `owner_id`. Filtering "
        "against the table's own column list does not help: those are columns too.",
        "Copy the fields a user may change by name, from a fixed allow-list "
        "(`const { name, bio } = req.body`, `_.pick(req.body, ['name', 'bio'])`), or "
        "validate the body against a schema that strips unknown keys.",
        unless=_r(r"\b(?:pick|omit)\s*\(|\[\s*['\"]\w+['\"]\s*,\s*['\"]\w+['\"]"
                 r"|\.filter\s*\([^;]*?\b[A-Z][A-Z0-9_]{2,}\s*\.\s*(?:includes|has|indexOf)\s*\("),
        confidence="high",
    ),
    Rule(
        "VX-JS-PROTO", JS, "Request input deep-merged into an object",
        _r(r"\b(?:_|lodash)\.(?:merge|mergeWith|defaultsDeep|set|setWith|zipObjectDeep)\s*\("
           r"|\b(?:\$|jQuery)\.extend\s*\(\s*true\b|\b(?:objectPath|dotProp|dottie)\.set\s*\("
           r"|(?<![\w$.])(?:deepmerge|mergeDeep|merge\.recursive|defaultsDeep|setValue|setByPath|setPath)\s*\("),
        "high", 1321,
        "A key of `__proto__` or `constructor.prototype` in the input writes to "
        "Object.prototype, and from then on every object in the process has the "
        "attacker's property: `isAdmin`, a template option, a shell path.",
        "Merge only known keys, reject `__proto__`, `constructor` and `prototype`, or "
        "parse into objects made with Object.create(null). Keep lodash at 4.17.21 or later.",
        when="tainted",
    ),
    Rule(
        "VX-JS-REGEX-INJECT", JS, "Regular expression compiled from request input",
        _r(r"(?<![\w$.])(?:new\s+)?RegExp\s*\(\s*(?P<arg>[^,)]+)"),
        "medium", 1333,
        "The client writes the pattern: `(a+)+$` freezes the event loop for every "
        "other request (ReDoS), and the pattern can match more than intended.",
        "Escape the input before compiling it (lodash `_.escapeRegExp`, or a "
        "backslash before every regex metacharacter), or match it as a plain string "
        "with includes().",
        when="tainted", unless=_r(r"\bescape\w*\s*\("),
    ),
    Rule(
        "VX-JS-XSS-JSX", JS, "Request input rendered as raw HTML",
        _r(r"\bdangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:|\.insertAdjacentHTML\s*\(|\bv-html\s*="),
        "high", 79,
        "dangerouslySetInnerHTML and insertAdjacentHTML skip the framework's escaping: "
        "markup in the input runs as script.",
        "Render text as a child (`{value}`), or sanitise with DOMPurify.sanitize() first.",
        when="tainted", unless=_r(r"\b(?:DOMPurify|sanitize\w*|escape\w*|xss)\s*[.(]"),
    ),
    Rule(
        "VX-JS-RANDOM", JS, "Math.random() used for a secret value",
        _r(r"(?i:token|secret|password|passwd|nonce|otp|salt|session_?id|api_?key|reset_?code)\w*['\"]?\s*[:=][^;]*\bMath\.random\s*\("),
        "medium", 338,
        "Math.random() is predictable; values derived from it can be guessed.",
        "Use crypto.randomBytes() or crypto.randomUUID().",
    ),
    Rule(
        "VX-JS-CIPHER", JS, "Weak or deprecated cipher",
        _r(r"\bcrypto\.createCipher\s*\(|createCipheriv\s*\(\s*['\"](?i:des[\w-]*|rc4|[\w-]*-ecb)['\"]"),
        "medium", 327,
        "createCipher derives a key without salt and reuses the IV; DES, RC4 and "
        "ECB mode do not protect the data.",
        "Use createCipheriv('aes-256-gcm', key, randomIv).",
    ),

    # ── Go ──────────────────────────────────────────────────────────────────
    Rule(
        "VX-GO-CMD", GO, "Shell command built from strings",
        _r(r"\bexec\.Command(?:Context)?\s*\((?:\s*\w+\s*,)?\s*\"(?:/bin/)?(?:sh|bash|zsh|cmd(?:\.exe)?|powershell)\"\s*,\s*\"[-/][cC]\""),
        "high", 78,
        "Passing a string to `sh -c` hands the shell anything spliced into it.",
        "Call exec.Command with the program and an argument list; no shell.", when="dynamic",
    ),
    Rule(
        "VX-GO-EXEC", GO, "Process started with request input",
        _r(r"\bexec\.Command(?:Context)?\s*\("),
        "high", 78,
        "Request input chooses the program or its arguments.",
        "Map input onto a fixed set of commands and validated arguments.", when="tainted",
        unless=_r(r"\"(?:/bin/)?(?:sh|bash|zsh|cmd(?:\.exe)?|powershell)\"\s*,\s*\"[-/][cC]\""),
    ),
    Rule(
        "VX-GO-TLS", GO, "TLS certificate verification disabled",
        _r(r"\bInsecureSkipVerify\s*:\s*true\b"),
        "high", 295,
        "Without verification any machine on the path can impersonate the server.",
        "Remove InsecureSkipVerify; add a private CA to RootCAs instead.",
        category="configuration", confidence="high",
    ),
    Rule(
        "VX-GO-SSRF", GO, "Outbound request to a customer-supplied URL",
        _r(r"\bhttp\.(?:Get|Head|Post|PostForm|NewRequest(?:WithContext)?)\s*\(|\b\w*[Cc]lient\.(?:Get|Post|Head)\s*\("),
        "high", 918,
        "The server fetches whatever address the customer names, including internal "
        "services and the cloud metadata endpoint.",
        _SSRF_FIX, when="tainted", unless=_r(r"\b(?:Query|Header|Form|URL)\(\)\.Get\(|\bc\.\w+\("),
    ),
    Rule(
        "VX-GO-PATH", GO, "File path built from request input",
        _r(r"\b(?:os\.(?:Open|OpenFile|ReadFile|WriteFile|Create|Remove|RemoveAll|ReadDir)|ioutil\.(?:ReadFile|WriteFile)|filepath\.Join|path\.Join|http\.ServeFile|c\.File)\s*\("),
        "high", 22,
        "`../` sequences or an absolute path in the input escape the intended "
        "directory.",
        _PATH_FIX, when="tainted", unless=_r(r"\bfilepath\.Base\s*\(|\bpath\.Base\s*\("),
    ),
    Rule(
        "VX-GO-XSS", GO, "Request input marked as safe HTML",
        _r(r"\btemplate\.(?:HTML|JS|URL|HTMLAttr)\s*\("),
        "high", 79,
        "template.HTML switches off html/template's escaping for this value.",
        "Pass the plain string and let html/template escape it.", when="tainted",
    ),
    Rule(
        "VX-GO-REDIRECT", GO, "Redirect to a customer-supplied location",
        _r(r"\bhttp\.Redirect\s*\(|\bc\.Redirect\s*\("),
        "medium", 601,
        "An open redirect lends the service's domain to phishing links.",
        _REDIRECT_FIX, when="tainted",
    ),
    Rule(
        "VX-GO-JWT", GO, "JWT parsed without verifying its signature",
        _r(r"\.ParseUnverified\s*\("),
        "high", 347,
        "ParseUnverified returns claims anyone could have written. Trusting them "
        "for identity lets anyone mint a token.",
        "Use jwt.Parse with a key function that checks the signing method.",
    ),
    Rule(
        "VX-GO-CIPHER", GO, "Weak cipher",
        _r(r"\b(?:des\.New(?:TripleDES)?Cipher|rc4\.NewCipher)\s*\("),
        "medium", 327,
        "DES and RC4 are broken.",
        "Use AES-GCM (crypto/aes + cipher.NewGCM) or chacha20poly1305.",
    ),

    # ── Java ────────────────────────────────────────────────────────────────
    Rule(
        "VX-JAVA-CMD", JAVA, "Process started from a built string",
        _r(r"\bRuntime\.getRuntime\(\)\.exec\s*\(|\bnew\s+ProcessBuilder\s*\("),
        "high", 78,
        "Spliced input chooses the program or its arguments; with `sh -c` it can "
        "add commands of its own.",
        "Pass a fixed program and a validated argument array to ProcessBuilder.",
        when="dynamic",
    ),
    Rule(
        "VX-JAVA-DESER", JAVA, "Java deserialization of a stream",
        _r(r"\bnew\s+ObjectInputStream\s*\(|\bnew\s+XMLDecoder\s*\("),
        "high", 502,
        "Deserializing attacker-supplied bytes runs gadget chains already on the "
        "classpath: remote code execution.",
        "Exchange data as JSON with an explicit schema; if you must deserialize, "
        "set an ObjectInputFilter allow-list.",
        tainted_severity="critical", file_unless=_r(r"\bsetObjectInputFilter\s*\("),
    ),
    Rule(
        "VX-JAVA-XXE", JAVA, "XML parser with external entities enabled",
        _r(r"\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory)\.newInstance\s*\(\s*\)"),
        "medium", 611,
        "The JDK parsers resolve external entities by default: a crafted document "
        "reads local files or makes the server issue requests.",
        "Set the disallow-doctype-decl feature, or XMLConstants.FEATURE_SECURE_PROCESSING.",
        file_unless=_r(r"disallow-doctype-decl|FEATURE_SECURE_PROCESSING|SUPPORT_DTD|ACCESS_EXTERNAL_DTD"),
    ),
    Rule(
        "VX-JAVA-TLS", JAVA, "TLS certificate or hostname verification disabled",
        _r(r"\bALLOW_ALL_HOSTNAME_VERIFIER\b|\bNoopHostnameVerifier\b"
           r"|(?:set(?:Default)?HostnameVerifier\s*\(|HostnameVerifier\b[^=]*=)\s*\(\s*\w+\s*,\s*\w+\s*\)\s*->\s*true"
           r"|\bcheckServerTrusted\s*\([^)]*\)\s*(?:throws\s+[\w.]+\s*)?\{\s*\}"),
        "high", 295,
        "Accepting any certificate or hostname lets anyone on the path impersonate "
        "the server.",
        "Use the default TrustManager; add private CAs to a trust store instead.",
        category="configuration", confidence="high",
    ),
    Rule(
        "VX-JAVA-CSRF-OFF", JAVA, "CSRF protection switched off",
        _r(r"\.csrf\s*\(\s*\)\s*\.\s*disable\s*\(|\.csrf\s*\(\s*(?:AbstractHttpConfigurer::disable|CsrfConfigurer::disable"
           r"|\w+\s*->\s*\w+\.disable\s*\(\s*\))"),
        "medium", 352,
        "With session cookies and CSRF off, a page on any other site can submit forms "
        "to this application as the signed-in user.",
        "Keep CSRF on for cookie sessions (Spring Security's default); turn it off only "
        "for stateless token APIs, and say so with SessionCreationPolicy.STATELESS.",
        file_unless=_r(r"SessionCreationPolicy\.STATELESS|oauth2ResourceServer|\bjwt\s*\("),
        category="configuration", confidence="high",
    ),
    Rule(
        "VX-JS-UPLOAD", JS, "Upload stored with the extension the client chose",
        _r(r"\b(?:cb|callback|done|next)\s*\(\s*null\s*,[^\n;]*\bfile\.originalname\b"),
        "high", 434,
        "multer stores the file under the client's own extension and nothing filters "
        "it: an `.html` or `.svg` served back from this origin runs the uploader's "
        "script with the viewer's session.",
        "Add a fileFilter that accepts only the types the feature needs, store under a "
        "generated name, and serve uploads with Content-Disposition: attachment.",
        file_unless=_r(r"\bfileFilter\b|\bmimetype\b|\ballowed\w*\b|\bALLOWED_\w+"),
    ),
    Rule(
        "VX-JAVA-CIPHER", JAVA, "Weak cipher or ECB mode",
        _r(r"\bCipher\.getInstance\s*\(\s*\"(?:DES|DESede|RC2|RC4|Blowfish|AES)(?:/ECB[^\"]*)?\""),
        "medium", 327,
        "DES, RC2 and RC4 are broken; a bare \"AES\" means AES/ECB, which leaks "
        "patterns in the plaintext.",
        "Use Cipher.getInstance(\"AES/GCM/NoPadding\") with a random IV.",
    ),
    Rule(
        "VX-JAVA-RANDOM", JAVA, "java.util.Random used for a secret value",
        _r(r"(?i:token|secret|password|nonce|otp|salt|sessionid|apikey|resetcode)\w*\s*=[^;]*\bnew\s+Random\s*\("),
        "medium", 338,
        "java.util.Random is predictable; values derived from it can be guessed.",
        "Use java.security.SecureRandom.",
    ),
    Rule(
        "VX-JAVA-SSRF", JAVA, "Outbound request to a customer-supplied URL",
        _r(r"\bnew\s+URL\s*\(|\bHttpRequest\.newBuilder\s*\(|\.uri\s*\(\s*URI\.create\s*\(|\.(?:getForObject|getForEntity|postForObject|postForEntity|exchange)\s*\("),
        "high", 918,
        "The server fetches whatever address the customer names, including internal "
        "services and the cloud metadata endpoint.",
        _SSRF_FIX, when="tainted",
    ),
    Rule(
        "VX-JAVA-PATH", JAVA, "File path built from request input",
        _r(r"\bnew\s+(?:File|FileInputStream|FileOutputStream|FileReader|FileWriter)\s*\(|\b(?:Paths\.get|Path\.of)\s*\(|\bFiles\.(?:readAllBytes|readString|readAllLines|newInputStream|lines|delete|write)\s*\("),
        "high", 22,
        "`../` sequences or an absolute path in the input escape the intended "
        "directory.",
        _PATH_FIX, when="tainted", unless=_r(r"\.getFileName\(\)|FilenameUtils\.getName\("),
    ),
    Rule(
        "VX-JAVA-XSS", JAVA, "Request input written into the response",
        _r(r"\.getWriter\(\)\.(?:write|print|println|append)\s*\(|(?<![\w.])out\.(?:write|print|println|append)\s*\("),
        "high", 79,
        "Input written unescaped into an HTML response runs as script in the "
        "victim's browser.",
        "Escape with an encoder (OWASP Java Encoder) or render through a template "
        "engine that escapes.",
        when="tainted", unless=_r(r"\b(?:Encode\.for\w+|escape\w*|esc|encode\w*|sanitize\w*|HtmlUtils\.htmlEscape|StringEscapeUtils\.escape\w*)\s*\(", re.I),
    ),
    Rule(
        "VX-JAVA-FORWARD", JAVA, "Request forwarded to a customer-chosen path",
        _r(r"\.getRequestDispatcher\s*\("),
        "high", 22,
        "A server-side forward skips the filters that guard URLs from outside: "
        "`/WEB-INF/web.xml` or an admin page is served to whoever names it.",
        "Forward only to paths from a fixed table, chosen by a key the request "
        "supplies.", when="tainted",
    ),
    Rule(
        "VX-JAVA-REDIRECT", JAVA, "Redirect to a customer-supplied location",
        _r(r"\.sendRedirect\s*\(|\"redirect:\"\s*\+|\.location\s*\(\s*(?:URI\.create|new\s+URI)\s*\("),
        "medium", 601,
        "An open redirect lends the service's domain to phishing links.",
        _REDIRECT_FIX, when="tainted",
    ),

    Rule(
        "VX-LOG-SECRET", ALL, "Password or secret written to the log",
        _r(r"\b(?:log|logger|LOG|LOGGER|console|Log|_logger|_log)\.(?:info|warn|warning|error|debug|trace|fatal|log|Information|Warning|Debug)\s*\("
           r"\s*(?:\"[^\"]*\"|'[^']*'|`[^`]*`)\s*(?:,|\+)[^;]*?"
           r"\b(?:\w*[Pp]assword|passwd|\w*[Pp]asswd|plainText[Pp]wd|\w*[Ss]ecret|apiKey|api_key|privateKey)\b"
           r"(?!\s*\.\s*(?:length|size|isEmpty|isBlank)\b|\s*\(|[\w$])"),
        "medium", 532,
        "Logs are kept for months, copied to log services and read by people who "
        "should never see a password: anyone with log access can sign in with it.",
        "Log that the secret was set, never its value. A one-time bootstrap password "
        "belongs in a file only the operator can read, or in an environment variable "
        "the operator sets.",
        confidence="high",
    ),

    # ── Ruby ────────────────────────────────────────────────────────────────
    Rule(
        "VX-RB-SQL", RUBY, "ActiveRecord query built from strings",
        _r(r"\.(?:where|order|reorder|group|having|joins|from|select|pluck|find_by_sql|lock|calculate)\s*\(?\s*\"[^\"]*#\{"),
        "high", 89,
        "Interpolating into an ActiveRecord fragment bypasses its quoting; the "
        "spliced value can rewrite the query.",
        "Use hash conditions (`where(name: x)`) or placeholders (`where(\"name = ?\", x)`).",
        unless=_r(_SQL_LITERAL),
    ),
    Rule(
        "VX-RB-SQL-ARG", RUBY, "ActiveRecord fragment taken from request input",
        _r(r"\.(?:order|reorder|group|having|joins|from|select|pluck|lock|find_by_sql)\s*\(\s*"
           r"(?P<arg>params(?:\[[^\]]+\])+|@?[a-z_]\w*)\s*\)"),
        "high", 89,
        "order(), group(), pluck() and friends insert their argument as raw SQL; "
        "`?sort=(CASE WHEN ...)` reads the database one bit at a time.",
        "Map the parameter onto an allow-list: order(SORTS.fetch(params[:sort], :created_at)).",
        when="tainted",
    ),
    Rule(
        "VX-RB-CMD", RUBY, "Shell command built from strings",
        _r(r"(?:^|[=(,]|\breturn)\s*`[^`]*#\{|%x[({\[]|\b(?:system|exec|spawn|IO\.popen|Open3\.\w+)\s*\(?\s*[\"']"),
        "high", 78,
        "A single command string goes through /bin/sh, so any spliced value can add "
        "commands of its own.",
        "Pass the program and its arguments separately: system(\"git\", \"log\", ref).",
        when="dynamic", unless=_r(r"\b(?:system|exec|spawn)\s*\(?\s*[\"'][^\"'#]*[\"']\s*,"),
    ),
    Rule(
        "VX-RB-EVAL", RUBY, "Code or method chosen by request input",
        _r(r"\b(?:eval|instance_eval|class_eval|module_eval)\s*\(?|\.(?:send|public_send|constantize|safe_constantize)\b"),
        "high", 94,
        "Request input decides which code runs.",
        "Map input onto an allow-list of methods or classes.", when="tainted",
        unless=_r(r"\.(?:public_)?send\s*\(?\s*:"),
    ),
    Rule(
        "VX-RB-DESER", RUBY, "Unsafe deserialization of request input",
        _r(r"\bMarshal\.(?:load|restore)\s*\(|\b(?:YAML|Psych)\.(?:load|unsafe_load|load_documents)\s*\("),
        "critical", 502,
        "Marshal and YAML.load construct arbitrary objects; on attacker-supplied "
        "bytes that is remote code execution.",
        "Use JSON.parse, or YAML.safe_load with permitted classes.", when="tainted",
    ),
    Rule(
        "VX-RB-TLS", RUBY, "TLS certificate verification disabled",
        _r(r"\bOpenSSL::SSL::VERIFY_NONE\b|\bverify_mode\s*[:=]>?\s*:?(?:none|VERIFY_NONE)\b|\bssl_verify(?:_peer)?\s*[:=]>?\s*false\b"),
        "high", 295,
        "Without verification any machine on the path can impersonate the server.",
        "Use VERIFY_PEER; add private CAs to the certificate store instead.",
        category="configuration", confidence="high",
    ),
    Rule(
        "VX-RB-MASS", RUBY, "Every request parameter permitted for mass assignment",
        _r(r"\bparams(?:\.require\([^)]*\))?\.permit!|\bparams(?:\[[^\]]+\]|\.require\([^)]*\))*\.to_unsafe_h\b"),
        "medium", 915,
        "permit! lets the request set any attribute, including `admin` or `owner_id`.",
        "List the permitted attributes explicitly with permit(:a, :b).",
    ),
    Rule(
        "VX-RB-XSS", RUBY, "Request input marked as safe HTML",
        _r(r"\.html_safe\b|(?<![.:\w])raw(?:\s*\(|\s+(?=[@a-z(]))|<%==|\.safe_concat\s*\("),
        "high", 79,
        "html_safe and raw switch off Rails' escaping for this value.",
        "Render the plain value and let ERB escape it; use sanitize() for markup.",
        when="tainted", unless=_r(r"\bsanitize\s*\("),
    ),
    Rule(
        "VX-RB-XSS-VIEW", RUBY, "Stored value printed as raw HTML",
        # `current_user.first_name.html_safe`: a field the user set, unescaped.
        # A literal (`'<i>'.html_safe`, `"...".inspect.html_safe`) is not matched.
        _r(r"(?<![\"'\w.@:])@?[a-z_]\w*(?:\.[a-z_]\w*)+\.html_safe\b|\braw\s*\(?\s*@?[a-z_]\w*\.[a-z_]\w*"),
        "medium", 79,
        "html_safe and raw print the value as markup. A field a user can edit "
        "(a name, a bio, a comment) then carries script to everyone who views it.",
        "Print the value plainly and let ERB escape it; use sanitize() where some "
        "markup must survive.",
        unless=_r(r"\b(?:sanitize|strip_tags|h|html_escape|t|to_json|inspect|render|link_to|content_tag)\b[\s(]"
                  r"|\.(?:to_json|inspect|html_escape|sanitize)\b|_path\b|_url\b|_tag\b"),
        paths=_r(r"\.erb$"),
    ),
    Rule(
        "VX-RB-REDIRECT", RUBY, "Redirect to a customer-supplied location",
        _r(r"\bredirect_to\b"),
        "medium", 601,
        "An open redirect lends the service's domain to phishing links.",
        _REDIRECT_FIX, when="tainted", unless=_r(r"\ballow_other_host:\s*false|only_path:\s*true|_path\b"),
    ),
    Rule(
        "VX-RB-SSRF", RUBY, "Outbound request to a customer-supplied URL",
        _r(r"\b(?:Net::HTTP\.(?:get|get_response|post|post_form|start)|URI\.open|HTTParty\.(?:get|post)|Faraday\.(?:get|post|new)|RestClient\.(?:get|post)|Excon\.(?:get|post)|(?<![.\w\"':])open(?=\s*\(|\s+[a-z@]))\s*\(?"),
        "high", 918,
        "The server fetches whatever address the customer names, including internal "
        "services and the cloud metadata endpoint. Kernel#open also runs `|cmd`.",
        _SSRF_FIX, when="tainted",
    ),
    Rule(
        "VX-RB-PATH", RUBY, "File path built from request input",
        _r(r"\b(?:File\.(?:read|open|write|readlines|binread|delete|join)|IO\.(?:read|readlines)|send_file|Pathname\.new|Rails\.root\.join)\s*\(?"),
        "high", 22,
        "`../` sequences or an absolute path in the input escape the intended "
        "directory.",
        _PATH_FIX, when="tainted", unless=_r(r"\bFile\.basename\s*\("),
    ),

    # ── PHP ─────────────────────────────────────────────────────────────────
    Rule(
        "VX-PHP-CMD", PHP, "Shell command built from variables",
        _r(r"(?<![>:$\w])(?:system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\([^;]*\$|(?:=|\breturn)\s*`[^`]*\$[^`]*`\s*;"),
        "high", 78,
        "The command line goes through the shell, so any spliced value can add "
        "commands of its own.",
        "Avoid the shell; if unavoidable, wrap every argument in escapeshellarg().",
        when="dynamic", unless=_r(r"\bescapeshellarg\s*\("), tainted_severity="critical",
    ),
    Rule(
        "VX-PHP-EVAL", PHP, "Code evaluated from a variable",
        _r(r"(?<![>:$\w])eval\s*\([^;]*\$|\bcreate_function\s*\(|\bpreg_replace\s*\(\s*['\"](.).*\1[a-z]*e[a-z]*['\"]"),
        "critical", 95,
        "The string is compiled and run as PHP.",
        "Remove eval; dispatch through an allow-list of functions.",
    ),
    Rule(
        "VX-PHP-INCLUDE", PHP, "File included by request input",
        _r(r"(?:^|[;{]|<\?php)\s*(?:include|require)(?:_once)?\b(?!\s*['\"]?\s*=>)"),
        "critical", 98,
        "Local or remote file inclusion: the request picks which file runs as PHP.",
        "Map the input onto a fixed list of templates.", when="tainted",
    ),
    Rule(
        "VX-PHP-DESER", PHP, "unserialize() on request input",
        _r(r"\bunserialize\s*\("),
        "critical", 502,
        "unserialize() instantiates any class with magic methods: object injection, "
        "often remote code execution.",
        "Use json_decode(); if you must, pass ['allowed_classes' => false].",
        when="tainted", unless=_r(r"allowed_classes['\"]\s*=>\s*false"),
    ),
    Rule(
        "VX-PHP-FILE", PHP, "File or URL opened from request input",
        _r(r"(?<![>:$\w])(?:file_get_contents|fopen|readfile|file|file_put_contents|unlink|opendir|scandir|copy|curl_init|simplexml_load_file)\s*\(|\bCURLOPT_URL\b"),
        "high", 22,
        "The request chooses which file is read or which URL the server fetches: "
        "path traversal, and SSRF through the http:// wrapper.",
        _PATH_FIX + " For URLs: " + _SSRF_FIX,
        when="tainted", unless=_r(r"\bbasename\s*\(|php://input"),
    ),
    Rule(
        "VX-PHP-XSS", PHP, "Request input echoed into HTML",
        _r(r"^\s*(?:echo|print)\b|<\?=|\bprintf\s*\("),
        "high", 79,
        "Input printed without escaping runs as script in the victim's browser.",
        "Escape on output with htmlspecialchars($v, ENT_QUOTES, 'UTF-8').",
        when="tainted",
        unless=_r(r"\b(?:htmlspecialchars|htmlentities|esc_\w+|wp_kses\w*|intval|absint|json_encode|wp_json_encode"
                 r"|e|strip_tags|render|number_format)\s*\(|\(int\)|\bfilter_var\s*\("),
    ),
    Rule(
        "VX-PHP-TLS", PHP, "TLS certificate verification disabled",
        _r(r"\bCURLOPT_SSL_VERIFYPEER\s*(?:,|=>)\s*(?:false|0)\b|\bCURLOPT_SSL_VERIFYHOST\s*(?:,|=>)\s*0\b|['\"]verify_peer['\"]\s*=>\s*false|['\"]verify['\"]\s*=>\s*false"),
        "high", 295,
        "Without verification any machine on the path can impersonate the server.",
        "Leave verification on; point CURLOPT_CAINFO at a private CA if needed.",
        category="configuration", confidence="high",
    ),
    Rule(
        "VX-PHP-HASH", PHP, "Password hashed with a fast digest",
        _r(r"\b(?:md5|sha1|hash\s*\(\s*['\"](?:md5|sha1|sha256)['\"]\s*,)\s*\(?\s*\$\w*(?i:pass|pwd)"),
        "high", 916,
        "MD5 and SHA digests are built to be fast; a leaked table of them is cracked "
        "in hours.",
        "Use password_hash() and password_verify().",
    ),
    Rule(
        "VX-PHP-EXTRACT", PHP, "Request input imported as variables",
        _r(r"\b(?:extract|parse_str)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)\b(?![^)]*EXTR_SKIP)"),
        "high", 621,
        "extract() lets the request overwrite any local variable, including "
        "$is_admin.",
        "Read the fields you need by name.",
    ),
    Rule(
        "VX-PHP-REDIRECT", PHP, "Redirect to a customer-supplied location",
        _r(r"\bheader\s*\(\s*['\"]Location:|\bredirect\s*\("),
        "medium", 601,
        "An open redirect lends the service's domain to phishing links.",
        _REDIRECT_FIX, when="tainted",
    ),
    Rule(
        "VX-PHP-RANDOM", PHP, "Predictable random value used for a secret",
        _r(r"(?i:token|secret|password|nonce|otp|salt|reset_?code|api_?key)\w*['\"]?\s*\]?\s*=[^;]*\b(?:rand|mt_rand|uniqid|lcg_value|str_shuffle)\s*\("),
        "medium", 338,
        "rand(), mt_rand() and uniqid() are predictable.",
        "Use random_bytes() or random_int().",
    ),

    # ── C# ──────────────────────────────────────────────────────────────────
    Rule(
        "VX-CS-CMD", CS, "Process started with request input",
        _r(r"\bProcess\.Start\s*\(|\bnew\s+ProcessStartInfo\s*\(|\.Arguments\s*=|\.FileName\s*="),
        "high", 78,
        "Request input chooses the program or its arguments; through cmd.exe it can "
        "add commands of its own.",
        "Map input onto a fixed command and validated arguments; use ArgumentList.",
        when="tainted",
    ),
    Rule(
        "VX-CS-DESER", CS, "Insecure .NET deserializer",
        _r(r"\bnew\s+(?:BinaryFormatter|NetDataContractSerializer|SoapFormatter|LosFormatter|ObjectStateFormatter)\s*\(|\bnew\s+XmlSerializer\s*\(\s*Type\.GetType\s*\(\s*(?![\"@])|\bTypeNameHandling\s*=\s*TypeNameHandling\.(?:All|Auto|Objects|Arrays)\b"),
        "high", 502,
        "These deserializers instantiate whatever type the payload names: remote code "
        "execution on untrusted input.",
        "Use System.Text.Json with concrete types; never BinaryFormatter.",
        tainted_severity="critical", confidence="high",
    ),
    Rule(
        "VX-CS-TLS", CS, "TLS certificate verification disabled",
        _r(r"\b(?:ServerCertificateValidationCallback|ServerCertificateCustomValidationCallback|RemoteCertificateValidationCallback)\s*\+?=\s*(?:\([^)]*\)|\w+)\s*=>\s*true\b|\bDangerousAcceptAnyServerCertificateValidator\b"),
        "high", 295,
        "Accepting any certificate lets anyone on the path impersonate the server.",
        "Remove the callback; add private CAs to the machine trust store instead.",
        category="configuration", confidence="high",
    ),
    Rule(
        "VX-CS-SSRF", CS, "Outbound request to a customer-supplied URL",
        _r(r"\.(?:GetAsync|GetStringAsync|GetStreamAsync|GetByteArrayAsync|PostAsync|SendAsync|DownloadString|DownloadData|(?<!File\.)OpenRead)\s*\(|\bnew\s+Uri\s*\(|\bWebRequest\.Create\s*\("),
        "high", 918,
        "The server fetches whatever address the customer names, including internal "
        "services and the cloud metadata endpoint.",
        _SSRF_FIX, when="tainted",
    ),
    Rule(
        "VX-CS-PATH", CS, "File path built from request input",
        _r(r"\bFile\.(?:ReadAllText|ReadAllBytes|ReadAllLines|OpenRead|OpenWrite|Open|WriteAllText|WriteAllBytes|Delete)\s*\(|\bPath\.Combine\s*\(|\bnew\s+FileStream\s*\(|\bPhysicalFile\s*\("),
        "high", 22,
        "`../` sequences or an absolute path in the input escape the intended "
        "directory; Path.Combine also discards the base for an absolute second part.",
        _PATH_FIX, when="tainted", unless=_r(r"\bPath\.GetFileName\s*\("),
    ),
    Rule(
        "VX-CS-XSS", CS, "Request input rendered as raw HTML",
        _r(r"\bHtml\.Raw\s*\(|\bnew\s+HtmlString\s*\(|\bResponse\.Write\s*\("),
        "high", 79,
        "Html.Raw switches off Razor's encoding for this value.",
        "Render the plain value and let Razor encode it.", when="tainted",
        unless=_r(r"\bHtmlEncode\s*\(|\bSanitize\s*\("),
    ),
    Rule(
        "VX-CS-REDIRECT", CS, "Redirect to a customer-supplied location",
        _r(r"(?<![\w.])Redirect(?:Permanent)?\s*\(|\bResponse\.Redirect\s*\("),
        "medium", 601,
        "An open redirect lends the service's domain to phishing links.",
        _REDIRECT_FIX + " In ASP.NET Core, LocalRedirect() enforces it.", when="tainted",
        file_unless=_r(r"\bUrl\.IsLocalUrl\s*\("),
    ),
    Rule(
        "VX-CS-CIPHER", CS, "Weak cipher or ECB mode",
        _r(r"\b(?:DES|TripleDES|RC2)\.Create\s*\(|\bnew\s+(?:DES|TripleDES|RC2)CryptoServiceProvider\s*\(|\bCipherMode\.ECB\b"),
        "medium", 327,
        "DES and RC2 are broken; ECB mode leaks patterns in the plaintext.",
        "Use AesGcm.",
    ),
)
