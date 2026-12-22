# What Vemirix scans, and what it deliberately does not

A security scanner is only useful while people still read its output. Every
rule on this page exists because a report that is mostly noise gets muted, and
a muted scanner finds nothing. This document is the contract: what is excluded,
what is downgraded, what is dropped, and why — so that a finding you dismiss is
one you dismissed on purpose, not one the tool hid from you.

## Exclusions

### `.vemirixignore`

Put a `.vemirixignore` in the repository root. Every scanner honours it, and
its rules are authoritative — a path excluded here is never read, never sent to
a model, and never stored.

The syntax is a gitignore subset:

```
build/                  # a directory named build, anywhere in the tree
/generated/             # only at the repository root
*.min.js                # a glob on the file name
docs/**/sample.py       # a path glob
!docs/real_config.py    # re-include something an earlier rule excluded
```

Blank lines and `#` comments are skipped. Later rules win, so a `!` negation
must come after the rule it overrides.

### Always excluded

Applied to every repository whether or not it ships a `.vemirixignore`. These
are directories whose contents are not the team's code to fix — package
manager output, virtualenvs, build artefacts, vendored third-party source:

```
.git/  __pycache__/  node_modules/  .venv/  venv/  env/  .tox/  .nox/
.mypy_cache/  .pytest_cache/  .ruff_cache/  site-packages/  dist/  build/
.eggs/  *.egg-info/  htmlcov/  .next/  vendor/  vendored/  third_party/
thirdparty/
```

### Test directories: excluded for code, scanned for credentials

Static analysis skips `tests/`, `spec/` and `migrations/`, because a finding
about a test's own code is a finding about code that never ships.

Secret detection does **not** skip them. A real AWS key committed to a test
fixture is a real leaked AWS key, and attackers do not honour directory
conventions. Instead, a test path counts as one signal that a credential is not
live — see below.

## Language support

| | Secrets | Dependencies | Static analysis |
|---|---|---|---|
| Python | yes | PyPI | yes (Bandit + Vemirix request-flow checks) |
| JavaScript / TypeScript | yes | npm | yes (Vemirix rules) |
| Go | yes | Go modules | yes (Vemirix rules) |
| Ruby (incl. ERB) | yes | RubyGems | yes (Vemirix rules) |
| Java | yes | Maven, Gradle | yes (Vemirix rules) |
| Kotlin | yes | Maven, Gradle | no |
| PHP | yes | Packagist | yes (Vemirix rules) |
| C# / .NET (incl. Razor) | yes | NuGet | yes (Vemirix rules) |
| Rust | yes | crates.io | no |
| Swift | yes | SwiftPM (Package.resolved) | no |
| Dart / Flutter | yes | Pub (pubspec.lock) | no |
| Elixir / Erlang | yes | Hex (mix.lock) | no |
| Everything else | yes | no | no |

Secret detection is language-agnostic and always was — an AWS key looks the
same in Go as in Python. It was only Python-flavoured because its file
extension list and its test-file conventions were.

Dependency scanning covers whatever OSV covers; what each ecosystem needs is a
parser for its lockfile. Resolution order is lockfile, then exact pins, then
*reported as unresolved* — see **Dependencies** below.

**Static analysis says what it did not read.** A repository with five or more
source files in a language no analyser here reads (Rust, Kotlin, Swift, C/C++,
Scala, Elixir, Dart) gets one `info` finding naming those languages. An absence of findings for a language otherwise reads
as an absence of problems, when it means the code was never analysed.

## Generated files

Lockfiles, minified bundles, source maps and snapshots are full of base64 that
is high-entropy by design — npm integrity hashes, Go module sums. The entropy
detector is switched off for them.

They are still scanned by the named-format patterns, because a lockfile can
legitimately carry a private registry URL with a live token in it:

```json
"resolved": "https://ghp_xxxxxxxx@npm.acme.com/private-pkg.tgz"
```

Skipping those files wholesale would trade one false positive for a real miss.

## Credentials that are not credentials

Roughly half of what a naive secrets scanner reports is not a secret. Vemirix
weighs four independent signals:

| Signal | Example |
|---|---|
| The value is a documented example | `AKIAIOSFODNN7EXAMPLE`, published in AWS's own docs |
| The value is structurally not live | `sk_test_…` (Stripe's test-mode prefix), zero-padding, `your_key_here` |
| The path is non-production | `tests/`, `docs/`, `examples/`, `*.example`, `conftest.py` |
| The identifier says so | `FAKE_STRIPE_KEY`, `DUMMY_TOKEN`, `SAMPLE_SECRET` |

The policy:

- **Two or more signals → suppressed.** Not reported at all.
- **Exactly one signal → reported, severity capped at `low`,** with the reason
  stated in the finding. One signal is not proof: real keys do get committed to
  test directories, and a variable called `FAKE_TOKEN` can still hold a real
  one.
- **An exact match against a published example → suppressed on its own.** This
  is the single exception to the two-signal rule, because it is not a heuristic.
  `AKIAIOSFODNN7EXAMPLE` appears in thousands of repositories and grants
  nothing.
- **Several low values in one non-production file → one finding.** A test
  suite for an auth library or a scanner holds credential-shaped fixtures on
  purpose. When a test, fixture, docs or template file has two or more of them
  (all already low), they are reported as one "Credential-shaped values in a
  test or example file" finding that lists every line. It still counts: a real
  key pasted into a test is still a leak.

Placeholder text includes `change-me` and `not-used` as well as `changeme`,
`your_key_here` and the like.

## The keyword rule judges the value, not the name

`token = "..."` is the noisiest rule in the scanner, because the keyword can be
the tail of an unrelated identifier and the value can be anything:

```python
REVISION_SCRIPT_TOKEN = "REVISION_SCRIPT_FILENAME"   # not a credential
STRIPE_SECRET_KEY     = "sk_live_9Kq3ZmT7wR2bXvN8"   # a credential
```

The *name* cannot tell those apart — `STRIPE_SECRET_KEY` is exactly what a real
credential is called. So the value is judged instead: a credential is at least
12 characters, contains no spaces, and is not a constant name, a dotted import
path, a URL or a word-shaped string.

Measured against every package installed in this project, that one rule
produced **6,561 of 6,910 findings — 95% of the output, essentially all of it
wrong**. The gate took the total to 455, with no criticals at all. The curated
corpus could not have found this: the shape only appears at the scale of real
libraries, which is an argument for scanning real code as well as a benchmark.

## The entropy detector

Pattern matching catches credential formats we know. The entropy detector is
the safety net for the rest: any quoted string of 20+ characters whose Shannon
entropy is at least 4.5.

Entropy alone cannot tell a random key from a long CamelCase identifier — both
score near the maximum, because their characters are distinct. Two structural
gates separate them:

- **Letters and digits.** Every credential format in use mixes them. The
  alphabet does not.
- **CamelCase coverage below 60%.** Identifiers are mostly made of words; keys
  are not.

The 60% threshold was measured, not chosen by taste. Against 20,000 random
strings per length over the base64 alphabet it discards 0.23% of 24-character
keys, 0.03% of 40-character keys and none at 64 characters, while the
identifiers that caused real false positives (`ABPersonViewController`,
`NFCISO15693ReadMultipleBlocksConfiguration`) score 0.72–0.92.

Counting CamelCase words instead of measuring their share looked equivalent on
examples and was not: it would have discarded 6% of random 40-character keys
and 23% of 64-character ones, because a long random string accumulates
word-shaped runs by chance. The measurement is in `evals/`; the rule is in
`app/scanners/python/secrets.py`.

## Git history

Deleting a credential from the code does not take it out of the repository.
Every clone and fork still holds the commit, and `git log -p` prints it. So a
scan also walks the history (`app/scanners/history.py`): the clone fetches the
last `max_history_commits` commits for the workspace's plan (200 free, 2,000
team, 20,000 enterprise; see `app/core/plans.py`), and every line those commits
*added* goes through the same credential rules as the checkout.

- **One finding per credential.** A key copied across forty commits is one
  finding, at the oldest commit in the window that added it. Values are
  compared by digest, never kept.
- **Still in the code means not from history.** A value that is also in the
  current checkout is reported once, by the checkout scan, at its current
  location. A key rotated in place is two findings: the old one (history) and
  the new one (checkout), because both need revoking.
- **No entropy-only matches.** "A random-looking string, in a file that no
  longer exists" is not something anyone can triage, and on real repositories
  it is most of what a history walk finds. Named formats, private keys, JWTs
  and keyword assignments are reported; the same non-live signals apply.
- **Bounded.** The walk stops at the plan's scanner time budget; findings up to
  that point are kept.

Checked on OWASP Juice Shop (13.10.2026, last 2,000 commits, 5 s): one
finding, an RSA private key added to `terraform/networking.tf` in e434ba50 and
since removed (it is one of Juice Shop's deliberate challenges). Nothing else.

History findings carry the commit they were read from (`commit_sha` on the
finding). Their file and line are where the credential was in that commit,
which may no longer exist. The fix is to rotate the credential; rewriting
history is optional and does not reach existing clones.

## Dependencies

The dependency scanner is the only one whose findings are facts rather than
inference: a CVE plus a version match is either true or it is not. Two things
have to be right for that to hold.

### Which versions get checked

In order of authority:

1. **A lockfile** — `uv.lock`, `poetry.lock`, `pdm.lock`, `Pipfile.lock`. These
   record what is installed, which is the only thing worth asking a
   vulnerability database about.
2. **Exact pins** — `package==1.2.3` in `requirements.txt` or `pyproject.toml`.
3. **Everything else is reported as unresolved.** A dependency declared as
   `>=1.0.1` with no lockfile could be any of a hundred versions, and guessing
   one produces either false positives (assuming the oldest) or false negatives
   (assuming the newest).

That third case produces an explicit low-severity finding naming the packages.
It has to: an empty dependency report reads as a clean bill of health, and
before this existed, a project declaring ranges — which is how most modern
Python projects are laid out — received exactly that for packages nobody had
looked at. Vemirix's own repository declared 34 dependencies this way and had
never had one checked.

### Gradle

Gradle builds resolve from Maven repositories, so their packages are checked as
OSV `Maven` packages (`group:artifact`), from three files:

- **`gradle.lockfile`** is a lockfile like any other. Each line names the
  configurations that use the module, so a module only test or compiler
  configurations use (`testRuntimeClasspath`, `annotationProcessor`, `kapt`)
  is *dev only*: two severity steps down, still listed. A module that ships
  from any Gradle file in the repository is never dev only.
- **`build.gradle` / `build.gradle.kts`**: literal versions, plus a version held
  in a variable defined in the same file (`val ktorVersion = "2.3.0"`). The
  Spring Boot plugin's version is the version of every Spring Boot artifact, so
  versionless starters take it, and Spring Boot 2 is flagged as end of life
  without a lockfile. BOM-managed, `gradle.properties` and dynamic (`1.+`)
  versions are reported as unresolved.
- **`gradle/libs.versions.toml`**, the version catalog, with `version.ref`.

### Where severity comes from

OSV reports severity as a **CVSS vector string**, not a number:

```json
"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:L/PR:L/UI:R/S:U/C:N/I:H/A:H"}]
```

`app/scanners/cvss.py` implements the CVSS v3.0/v3.1 base-score formula and
computes the number. Failing that, in order:

1. The GitHub advisory's own severity label (`CRITICAL`/`HIGH`/`MODERATE`/`LOW`),
   used for CVSS v4-only advisories where no v3 vector exists.
2. `medium`, with the finding stating that the advisory carried no severity data
   and the severity was defaulted.

Every dependency finding says which of these it rests on. A severity derived
from a CVSS vector and one defaulted because nothing was published should not
look alike in a report.

### One finding per package, judged for where it runs

Botsmith, a Fastify + Vite pnpm monorepo, was scanned on 14.10.2026 and came
out 100/Critical with 95 findings, 93 of them advisories. Its owner checked
every one against the code; almost none described something exploitable. The
scanner now does four things about that, all in `app/scanners/python/deps.py`
and the modules it names:

1. **One finding per package version.** fast-uri used to be eight findings and
   axios twenty. A package is upgraded once, so it is one finding: severity is
   the worst advisory that applies, each advisory is listed inside with its own
   rating and fix, and the remediation names the version that clears them all.
2. **Where it runs** (`dep_context.py`, from the pnpm or npm v2+ lockfile
   graph). A package only devDependencies reach (vitest, vite, postcss) is
   *dev only*: two severity steps down, low confidence, still listed. So is
   anything only an install-time helper reaches (bcrypt → node-pre-gyp → tar).
   A monorepo's root package.json and workspaces only linked as
   devDependencies (shared lint config) do not ship. A transitive runtime
   package keeps its severity at medium confidence and says what pulls it in.
3. **What the advisory needs** (`dep_judgement.py`). "The following MUST ALL be
   true", "only apps that ...": one step down. A prototype-pollution gadget
   needs a separate pollution bug first: one step down. An advisory about
   Node's HTTP/2 adapter or `NO_PROXY` on a package only browser bundles use:
   low. Each adjustment is written next to the advisory in the finding.
4. **An unsupported framework is the finding.** When the installed major is
   past end of life (Fastify 4, Vue 2, AngularJS, Django before 5.2, Spring
   Boot 2), one high finding says so, and the vulnerable packages that only it
   pulls in are folded into it: they cannot be fixed one by one, and the
   upgrade removes them. The table is short and dated on purpose.

pnpm's v9 lockfile quotes scoped keys (`'@fastify/jwt@8.0.1':`), which the
old line parser skipped, so every scoped package was reported as "not pinned,
no lockfile" on a repository with its lockfile committed. It is now parsed as
YAML, all lockfile versions (v5, v6, v9), and workspace packages
(`workspace:*`, `link:`) are recognised as the repository's own code.

None of this hides a finding: the version match is still a fact. With no
lockfile graph (yarn, npm v1), only direct dependencies can be placed, and
everything else counts as runtime.

## The running deployment

A repository can be pointed at the site it runs on, and a scan then covers
both. The two halves answer the same question from opposite ends: the code says
the cookie is set with `SameSite`, the deployment says it is not.

```
PUT /workspaces/{id}/repos/{repo_id}/deployment  {"deployed_url": "app.example.com"}
```

**Refused unless the hostname is verified for that workspace**, and re-verified
before every scan. A stale configuration cannot quietly authorise traffic to a
host that now belongs to somebody else. When verification has lapsed the scan
reports an `info` finding saying the deployment was not examined — a user who
configured a URL and sees no web findings has to be able to tell *nothing
wrong* from *never looked*.

### Passive means passive

Every request is one a browser makes anyway: a GET, no payload, no injected
parameter, no attempt to make the application misbehave. Findings come from
reading responses. Active probing — injection payloads, auth bypass, fuzzing —
is a different product with different legal weight, and mixing them means the
cautious half inherits the risk of the other.

Budget: 16 requests, 8s timeout each, identifying as `Vemirix-Scanner` with a
contact URL. A scanner disguised as a browser is indistinguishable from an
attacker.

### What is checked

| | |
|---|---|
| Headers | CSP (absent, or `unsafe-inline`/`unsafe-eval`), HSTS (absent or short), `nosniff`, clickjacking protection via either `X-Frame-Options` *or* CSP `frame-ancestors`, `Referrer-Policy`, `*` CORS combined with credentials, version banners |
| Cookies | `Secure`, `HttpOnly`, `SameSite` — rated higher when the name suggests a session |
| Transport | Obsolete TLS, plain HTTP served without redirecting |
| Exposed paths | `/.env`, `/.git/config`, `/.git/HEAD`, `/.aws/credentials`, `/phpinfo.php`, `/server-status`, `/actuator/env`, `/.DS_Store` |

### The problem that makes or breaks path probing

**Asking for `/.env` and getting a 200 does not mean `/.env` exists.** A
single-page app answers 200 with its index for every path, and a scanner that
does not know this reports a dozen critical exposures on every React site it
sees.

So before probing, Vemirix asks for a path that cannot exist. If that returns
200, probing is abandoned for that host and the scan says so — an honest
*cannot tell* rather than a page of invented findings. Where probing does go
ahead, a response still has to **look like the file it claims to be**:
`/.git/HEAD` must contain a ref, `/.env` must look like key-value pairs.

`/.git/config` and `/.git/HEAD` are collapsed into one finding. They are the
same problem said twice.

### Active probing: `live` mode

`live` mode (and only `live` mode) goes one step past passive: it sends the
site requests a browser would not, to see how it behaves. Because that is a
different product with different weight, it runs behind three locks, every one
checked before a single request leaves:

1. **A server kill switch** — `LIVE_SCANS_ENABLED`, off by default. While it is
   off, `live` is refused with `422` at creation, and even if a job slips
   through, the worker re-checks and sends nothing.
2. **Domain ownership** — the same `require_verified` gate the passive
   deployment check uses, on the repository's configured deployment URL.
3. **`safe_http`** — so, as everywhere else, only a publicly routable host on
   port 80/443 is ever contacted.

Even behind those locks, what it sends is deliberately mild and
non-destructive:

- An `OPTIONS` request, reading the `Allow` header to report dangerous methods
  (`TRACE` → Cross-Site Tracing, `medium`; the write verbs `PUT`/`DELETE`/
  `PATCH` → a surface to check, `low`). It never *calls* those methods.
- One unique, harmless marker in a query string, flagged `medium` if the
  response echoes it back into HTML unescaped — the shape of reflected XSS. The
  marker is no script and no payload; it cannot change state.

Budget: 8 requests. When a lock stops the scan, it says so with an `info`
finding rather than going silent, for the same reason the passive check does.

### The audit log

Active scanning sends real traffic to a real site, so there is an account of
exactly what was sent: one row per request in `web_scan_requests` (scan job,
workspace, host, method, path, response status). Only metadata — never request
bodies or response contents. If someone asks "what did Vemirix send my site?",
the answer is these rows.

### The body of an exposed file is never stored

A finding for an exposed `/.env` exists precisely because the file holds
credentials. Putting its contents in the evidence would copy the exposure into
our database, our PDF and our UI. The finding records that the file is
reachable and that its content matched; the body is withheld.

## Static analysis outside Python

JavaScript/TypeScript, Go, Java, Ruby, PHP and C# go through Vemirix's own rules
(`app/scanners/polyglot/`). No toolchain, no network, nothing to install: the
rules are regular expressions over source lines plus a small amount of data
flow, within a file and across calls between files. Each rule is a *sink* and
a condition on what reaches it:

| Condition | Meaning | Examples |
|---|---|---|
| always | The call is wrong whatever reaches it. | TLS verification off, `BinaryFormatter`, JWT `none`, `permit!` |
| spliced | Wrong when a non-constant value is spliced into the string. A value passed as a bound parameter is the fix, so it does not count. | SQL text |
| dynamic | As spliced, but request input anywhere on the line counts too. | shell commands, `eval` |
| tainted | Fine with the service's own values, wrong with the customer's. | SSRF, path traversal, XSS, open redirect, deserialization, `include` |

Two forms that look like sinks are not, and are left alone:

- **A URL whose host is written in the code.** `fetch(`${BASE}/bot${token}`)`
  with `BASE = "https://api.telegram.org"` sends customer input only into the
  path; the host cannot move, so it is not SSRF. The literal must reach a `/`
  after the host: `${BASE}${input}` is still reported, because an input of
  `@evil.test` changes where it goes.
- **Tagged SQL templates.** Prisma's `$queryRaw`/`$executeRaw`/`Prisma.sql` and
  the `sql` tag of postgres.js, slonik and drizzle send every `${}` as a bound
  parameter, across however many lines the query takes.
  `$queryRawUnsafe(...)`, `Prisma.raw()` and untagged templates are still
  reported.

Two more forms are not open redirects, although request input reaches the
call:

- **A fixed relative path.** `res.redirect(`/events/${slug}`)` stays on this
  host whatever `slug` is. The literal has to reach a character after the
  slash: `"/" + next` is still reported, because `next = "/evil.test"` makes
  it `//evil.test`, another host.
- **A validated target.** The value went through a function whose body checks
  it is a same-site path or an allowed host (`startsWith('/')` and `//`, a
  parsed URL's host or origin, an allow-list), or a framework validator
  (`url_has_allowed_host_and_scheme`, `Url.IsLocalUrl`,
  `wp_validate_redirect`), on the way in or in a guard on the lines above.
  The function is recognised by what it does, not its name.

And two forms of SQL are not injection, although a value is spliced into the
text (`app/scanners/polyglot/context.py`):

- **A placeholder list.** `ids.map(() => '?').join(', ')`,
  `implode(',', array_fill(0, count($ids), '?'))`: every literal in the
  expression is a placeholder or punctuation.
- **Column names from an allow-list.** `keys.map((k) => `${k} = ?`)` where
  `keys` was filtered with `.includes()`/`.has()` against a list the service
  holds; and a lookup in a constant table, `ORDER BY ${SORTS[sort]}`. If the
  allow-list is the table's whole column list, the bug is mass assignment, and
  that rule reports it instead.

### Checks that need more than one line

`app/scanners/polyglot/structure.py` (JavaScript unless noted):

| Rule | What | Reported when |
|---|---|---|
| `VX-JS-XSS-TEMPLATE` | A template prints a value raw: EJS `<%- %>`, Handlebars `{{{ }}}`, Nunjucks `\| safe`, Pug `!=` | The name it prints is bound, in the JavaScript, to a repository function that builds HTML without escaping first (a tag in a string literal, or a markdown renderer, and no escaper in its body), or to request input. Bound to a function that escapes first, it is left alone. `include()` and a layout's `body` are not data. |
| `VX-JS-PROTO-MERGE` | Prototype pollution through the repository's own deep merge | A function that walks keys, recurses or follows a dotted path, writes `target[key] = ...` and never mentions `__proto__`/`constructor`/`prototype`/`hasOwnProperty` is called with request input as a source. Reported at the call. |
| `VX-REDOS` | A regular expression that backtracks exponentially (JS, Java, C#, PHP, Ruby; not Go, whose RE2 is linear) | A repeated group contains a repeated atom that every other required part of the group could also match: `([a-z0-9_.+-]+)*`, `(\d+\s?)+`, `(a[a-z]+)*`, `(\w\|\d)+`. A separator the atom cannot match (`(-[a-z0-9]+)*`, `(\d+\.)*`), atomic groups and possessive quantifiers are linear and left alone. |

New line rules beside them:

| Rule | What |
|---|---|
| `VX-JWT-ALG-HEADER` (all languages) | A JWT verified with the algorithm the token's own header names: `hmac(header.alg, ...)`, `algorithms: [header.alg]`. Critical: the attacker picks `none`, an unknown name, or HS256 against a public key. A header object the code wrote itself (when signing) and comparisons (`header.alg !== 'HS256'`) are not reported. |
| `VX-JS-JWT-KEYALG` | `jwt.verify(token, publicKey)` with no `algorithms` on the line or the next three: algorithm confusion. |
| `VX-JS-JWT-MIXED` | An `algorithms` list with both HS* and RS*/ES*/PS*. |
| `VX-JS-MASS` | The request body copied wholesale into a record: `Object.keys(req.body)`, `Model.create(req.body)`, `Object.assign(user, req.body)`, `{...req.body}` in an update. `_.pick`, a literal field list and `Object.keys(req.body).length` are left alone. |
| `VX-JS-PROTO` | Request input passed to lodash `merge`/`set`/`defaultsDeep`, `$.extend(true, ...)`, `deepmerge`, `objectPath.set`. |
| `VX-JS-REGEX-INJECT` | `new RegExp(request input)` without an escape. |
| `VX-JS-XSS-JSX` | Request input in `dangerouslySetInnerHTML`, `insertAdjacentHTML` or `v-html` without a sanitiser. |

One rule runs over Python too: a secret read from the environment with a
literal fallback (`process.env.JWT_SECRET || 'dev_secret_change_me'`,
`os.environ.get("SECRET_KEY", "insecure")`, `ENV.fetch`, `env()`, `@Value`)
is a medium configuration finding (`VX-SECRET-FALLBACK`): if the variable is
missing in production the service starts and signs with a string anyone can
read. An empty default, a non-secret name (`PORT`, `*_URL`, `*_ID`), or a file
that throws when the variable is missing is left alone. On
node-express-realworld-example-app it finds the three `'superSecret'`
fallbacks; on Juice Shop, which uses empty defaults, nothing.

**Request input** means the framework's own accessors — `req.query`,
`r.URL.Query()`, `@RequestParam`, `params[...]`, `$_GET`, `[FromQuery]` and
their relatives — and any variable assigned from one, followed top to bottom
through the file. Three things stop it:

- a sanitiser on the way in (`basename`, `filepath.Base`, `Path.GetFileName`,
  `parseInt`, `(int)`, `htmlspecialchars`, ...);
- reassignment from a clean value, so a name reused in the next handler starts
  clean;
- a call that takes the input and returns something else — a query result, a
  fetched record — so echoing a database row is not reported as reflected XSS.

**SQL in identifier position is not reported.** `"SELECT ID FROM $wpdb->posts
WHERE ID = %d"` splices a table name from the application's config; the
injection that matters is in values. SQL with request input reaching it is
`high`; SQL spliced from the service's own variables is `medium`.

**One flow, one finding.** `target = join(dir, name)` followed by
`send(target)` is one path traversal, reported on its first line.

**Across files and function calls.** A handler that reads `req.query.name`
and hands it to `readUpload(name)` in another file is followed into
`readUpload`, and a sink there is reported with where the input came from:
*passed into `readUpload()` from src/routes/files.ts:9*. Small helpers that
return request input (`getParam(r, "id")`, `const q = (req, k) => req.query[k]`)
count as request sources wherever they are called. Flows are followed two calls
deep from where the request is read.

There is no parser and no type checker behind this, only names, so the rules
for joining a call to a definition are strict, and each one exists because the
looser version reported something on a real repository:

- A call resolves to its own file first, then to the only definition of that
  name in the language, narrowed by argument count, by the qualifier naming the
  file or Go package, and by directory. Two candidates left means no edge.
- A bare call never reaches another file's class member; in Java and C#, which
  have no free functions, a bare call stays in its file.
- Library-style method names (`send`, `get`, `find`, `info`, `load`, ...) never
  resolve across files when called on an object: `res.send(req.body)` is
  Express's `send`, not the repository's.
- In Java, C# and Go a parameter is only seeded when its declared type can hold
  text — `string`, `String`, `Uri`, `[]byte`, a list of strings. `Guid itemId`
  and `long id` cannot carry `../`. The cost: the application's own DTO
  classes (`save(UserDto dto)`) are not followed.
- Sanitisers and lookups at the call break the flow, as they do in an
  assignment: `renderInvoice(Number(req.params.id))` passes a number.
- A helper counts as a source only if it is short (an accessor, twelve lines or
  fewer) and returns the input; a long function that reads the request and
  returns an id it just inserted is not one.

Cross-file findings carry `medium` confidence, where the same flow inside one
function is `high`: the edge was inferred from a name.

What it cannot do, stated so nobody mistakes silence for safety: apart from
redirect validators, it does not know that a helper validates its argument, it does not follow input through
object fields or framework dispatch (route tables, dependency injection by
interface with several implementations), and ASP.NET MVC actions that bind
parameters without a `[From...]` attribute are not treated as request input.

**Measured noise on real code** (13.10.2026, with cross-file tracking): OWASP
Juice Shop 20 findings, its deliberate SQL injection, SSRF and path traversal
among them; Mastodon 4; Jellyfin 10; spring-petclinic 0; gin-gonic/examples 0.
WordPress core 144, of which 101 are `medium` SQL built from WordPress's own
fragments (`$where`, `$orderby`) — the same pattern Bandit's B608 reports in
Python.

Before cross-file tracking these read Jellyfin 5 and WordPress 134. The new
findings are real flows from a request to a file, include or unserialize call
that the application guards elsewhere: Jellyfin's configuration and library
endpoints passing a route value into `Path.Combine`, WordPress's theme editor
and upload paths, the HMAC-checked `unserialize` in the customizer. Six
WordPress XSS findings went away in the same change, because WordPress's own
escapers (`esc_html`, `esc_attr`, `sanitize_key`, ...) now count as
sanitisers. Juice Shop, Mastodon, petclinic and gin-gonic/examples are
unchanged.

Recall on deliberately vulnerable apps: WebGoat gains two SQL injections where
the lesson passes the query string into a helper that runs it, and WebGoat.NET
gains its path manipulation lesson, where the handler hands the file name to
`ResponseFile()`. NodeGoat, DVNA, RailsGoat and go-test-bench are unchanged;
their flows either stay in one file or go through dispatch tables this does
not read.

Scanning takes about 1.7x as long: WordPress core 11s before, 19s after.

### Other spellings of the same JavaScript bugs

A second eventdesk-shaped case (`evals/corpus/sast_js_eventdesk`, 09.12.2026)
spells the bugs above differently; three small changes cover it:

- `VX-JWT-ALG-HEADER` also reads a header held in `head` (`mac(head.alg, ...)`),
  and stays quiet when `head` is an object literal written by the code.
- `VX-JS-MASS` stays quiet when body keys pass `.filter(k => EDITABLE.includes(k))`
  against an UPPER_CASE constant.
- A merge helper the repository defines is judged by its body
  (`VX-JS-PROTO-MERGE`, at the call with request input), not by the name-based
  `VX-JS-PROTO` line rule, so it is reported once. A helper whose every
  `x[key] =` writes into a local it created as `{}` or `[]` (a clone) is not a
  merge: this removed 2 findings on Parse Server (`redactBuffers`). Nothing else
  changed on the 8 JavaScript repositories.

### Spring applications and other cross-file Java checks

Added 09.12.2026 after the "stockroom" report (2 of 8 found).
`app/scanners/polyglot/spring.py` reads routes (`@GetMapping` ... with the
class's `@RequestMapping` prefix), the role rules that guard them and the
interceptor registrations:

| Rule | Reports | Stays quiet for |
|---|---|---|
| `VX-JAVA-AUTHZ-MISSING` (high) | a write route that no role rule covers -- hand-written interceptor table (`new Rule("POST", "/api/x", Role.CLERK)`), Spring Security `requestMatchers(HttpMethod.POST, ...).hasRole(...)`, or `@PreAuthorize`/`@Secured` -- while siblings in the same controller are covered | a role check in the handler; class-level `@PreAuthorize`; siblings that need only the lowest role; the caller's own account (`/me`, `/password`, `/avatar`, `/email`, `/settings`...) |
| `VX-JAVA-ROLE-ESCALATION` (high) | `insert/create/save(... body.role())` or `setRole(s)(body.getRole())` with no comparison to the caller's role | `atLeast`, `compareTo`, `ordinal`, `!= Role.X`, an allowed set; a route gated at the top role |
| `VX-JAVA-CSRF-GAP` (medium) | session-authenticated write routes outside a custom CSRF interceptor's path patterns, once per controller | JSON-only routes, routes outside the session check (login) |
| `VX-JAVA-CSRF-OFF` (medium) | Spring Security `csrf().disable()` / `csrf(AbstractHttpConfigurer::disable)` in a config with form login | stateless, basic-auth or token-only configs |
| `VX-JAVA-UPLOAD` (high if served inline) | a `MultipartFile` stored with the extension from `getOriginalFilename()` | an extension allow-list |
| `VX-JAVA-TLS` | also an empty `checkServerTrusted` written over several lines | a trust manager that delegates |
| `VX-LOG-SECRET` (medium, all polyglot languages and Python) | a log call passing a variable named password/secret/apiKey | the word in the message only, `.length()`, `passwordHash`, UPPER_CASE constants |

Also: `VX-JAVA-XXE` is high when the file is a controller that reads the parsed
text back (`getTextContent()`), since the entity's file comes back in the
response; `VX-JAVA-SSRF` no longer fires on `URI.create(...)` alone (parsing is
not a request; `HttpRequest.newBuilder(...)` is); `ResponseEntity...location(URI.create(x))`
is an open redirect. Node: `VX-JS-UPLOAD` for multer storage named after
`file.originalname` with no `fileFilter`. Python: `VX-PY-UPLOAD` for a route
saving `request.files[...]` under its own name with no extension check.

Noise check (8 Java repos: WebGoat, Shiro, eladmin, halo, jhipster sample,
mall, petclinic, piggymetrics): 3 false SSRF gone; new are WebGoat's open
redirect, role-escalation and CSRF-off lessons and one eladmin upload route
without the `@PreAuthorize` its siblings carry. A first version also reported 4
eladmin self-service routes (`/center`, `/updatePass`) and 2 piggymetrics
API-only `csrf().disable()`; both are now quiet. 8 JS and 13 Python repos:
unchanged (one MLflow log line naming a password *setting* was dropped by
ignoring UPPER_CASE names).

## Python request-flow checks

Bandit has no rule for SSRF, path traversal or an unverified JWT, because each
is a call that is fine with the service's own values and wrong with the
customer's. `app/scanners/python/flows.py` reads each Python file with `ast`
and follows request input through assignments inside a function.

| Rule | Reports | Stays quiet for |
|---|---|---|
| `VX-PY-SSRF` (high) | `requests` / `httpx` / `urllib3` / `aiohttp` calls and `urlopen` whose URL comes from the request | a written `https://host/` prefix, or the service's own base URL followed by `/`; a function that checks the host (`hostname`, `netloc`, an allow-list) |
| `VX-PY-PATH` (high) | `open`, `send_file`, `FileResponse`, `os.remove`, `shutil.*` with a path from the request | `basename`, `secure_filename`, the project's own `*safe*` / `*valid*` / `*sanitiz*` helpers, `send_from_directory`, a function that checks containment (`resolve`, `is_relative_to`, `commonpath`) |
| `VX-PY-SQL` (high) | request input spliced into query text (f-string, `+`, `%`, `.format`, `.join`), in one call or in pieces (`clauses.append(f"...{q}...")`, then `" AND ".join`), that reaches `execute` / `executemany` / `executescript` / `raw`. Reported where the input goes in | bound parameters, `",".join("?" for _ in ids)` placeholders, a value checked with `in` / `not in` / `isidentifier()` / `re.fullmatch` first (sort columns), `int(...)`, SQLAlchemy expressions; a statement Bandit's B608 already reports |
| `VX-PY-IDOR` (high) | a logged-in route (`@login_required`, `Depends(get_current_user)`...) that loads a record by an ID from its URL and returns it with no ownership check, in a file where another logged-in route does check | routes without login (public data), admin/staff/permission decorators, a lookup scoped to the user, `if ... user ...: abort/raise/return`, a call to the project's own `check_*` / `can_*` / `*permission*` / `*owner*` helper |
| `VX-PY-JWT` (critical) | `jwt.decode` with `verify_signature: False`, `verify=False` or the `none` algorithm | a module that also verifies tokens (decoding unverified to read the issuer first is the correct two-step) |

Request input means Flask/Werkzeug, Starlette and Django request attributes
(`request.args`, `request.json`, `request.query_params`, `request.GET`...)
and the plain parameters of a route function (`@app.get`, `@router.post`...):
unannotated, `str`, URL types, or `Query()` / `Path()` / `Form()` defaults.
`Depends(...)` and typed objects are the service's own, and so are Flask
route parameters with an `int`, `float` or `uuid` converter. Flow into a
helper defined in the same file is followed one level deep (a route passing
`request.form["image_url"]` to `fetch_image(url)` reports the fetch inside
it); flow across files is not, and the AI triage agent's candidates still
cover that. A host check means an allow-list, an IP check or a compared
`hostname` / `netloc`: `if not parsed.netloc` only checks that a host exists.

Bandit's B303/B324 (MD5, SHA-1) inside a function or statement that names a
password is relabelled *Weak password hashing* (high, CWE-916) with a
password-hashing fix, instead of the generic weak-hash text.

Added 08.12.2026 after the toolshed report (3 of 6 known issues missed). On
the same 13 repositories the new rules add one finding, PyGoat's SQL
injection lab (real); `VX-PY-IDOR` reports nothing on them.

Checked on 13 real repositories (Flask, Saleor, NetBox, MLflow, Superset,
Zulip, Netflix Dispatch, the FastAPI full-stack template, Juice Shop, Mastodon,
Sentry self-hosted, awesome-compose and the deliberately vulnerable PyGoat):
the only reports are PyGoat's SSRF lab and file-read lab, both real. The
first version also reported Saleor's unverified peek before its verified
decode and two MLflow handlers behind `validate_path_is_safe`; the module-wide
verify check and the validator rule are what removed them.

The four secrets rules added with it:

| Rule | Catches | Stays quiet for |
|---|---|---|
| npm Access Token | `npm_` + 36 characters | |
| Password in connection URL | `postgresql://user:pw@host`, MySQL, MongoDB, Redis, AMQP, MSSQL... | letters-only passwords (`password`, `postgres`), `${VAR}`, `%s` |
| Framework secret key | `SECRET_KEY`, `SECRET_KEY_BASE`, `APP_KEY`, `JWT_SECRET`... = a quoted literal | `os.environ[...]`, an alphabet run |
| Credential in configuration file | unquoted `NAME_PASSWORD: value` in YAML, dotenv, properties, INI | `${VAR}`, names that only contain the word (`password_min_length`), low-entropy values, non-ASCII text (translations) |

Across the same 13 repositories they add two findings outside PyGoat, both
MLflow test Compose files with a connection-URL password, reported as low
because of the `tests/` path.

## Architecture map and logic checks (ArchLens)

Every scan, in every mode, runs [ArchLens](https://github.com/Holmsbergsviti/ArchLens)
over the checkout (`app/scanners/architecture`). It builds a map of the
application (services, components, databases, queues, outside systems, and
the flow from each entry point) and runs its logic checks on every method.

- The map is stored per scan (`scan_architectures`) and every finding of the
  scan, from any scanner, is pinned onto it (`findings.arch_node_id`): the
  component whose lines hold it, else the smallest component in its file,
  else the service whose folder holds it, else the only service.
- Logic findings get category `logic`. Rules that describe abuse of business
  logic (race on a balance, negative quantities, workflow state skipped,
  stacked discounts, overflow, self-transfer, cents truncated...) map
  error/warn to high/medium; correctness rules map to medium/low. ArchLens's
  notes are not reported. `.vemirixignore` applies.
- ArchLens is pinned to one commit by `ARCHLENS_REF` in the Dockerfile; CI
  installs the same commit. It runs in a subprocess with a time limit
  (`ARCHLENS_TIMEOUT_SECONDS`) and no secrets in its environment. When Node or
  ArchLens is missing, or the run fails, the scan goes on without a map.
- A pr-mode scan subtracts the base branch's logic findings by fingerprint,
  like every other scanner's.
- The AI triage agent (deep mode) sees, for each item, the component it is in
  and the entry points that reach it, has an `entry_points` tool for any other
  file, and triages logic findings too. Agents get the same through
  `get_architecture` (MCP) / `GET /agent/scans/{id}/architecture`, and the
  PDF report has a "How the code fits together" part in its overview.

## Static analysis checks we disable

Vemirix wraps [Bandit](https://bandit.readthedocs.io). These checks are skipped,
each for a stated reason — the full text lives in `_SKIP_TESTS` in
`app/scanners/python/sast.py`:

| Check | Why |
|---|---|
| `B101` assert_used | pytest suites are built on `assert`. |
| `B404` import_subprocess | Importing a module is not a finding. |
| `B603` subprocess_without_shell | Fires on `subprocess.run([...])`, the recommended secure form. Flagging it punishes the fix. |
| `B607` partial_path | PATH hygiene, not a security boundary, and it lands on the same line as B603. |
| `B104` bind_all_interfaces | A container has to bind `0.0.0.0` to receive traffic; the network boundary is the orchestrator's. It also fires wherever a library compares a host against the wildcard address. |
| `B401`–`B410` import of telnetlib, ftplib, pickle, the XML parsers, lxml | Importing a module is not a finding. Each has a call check (`B301`, `B312`, `B313`–`B320`, `B321`) that reports the actual use, so the import only ever doubled it. `B411`–`B415` have no call counterpart and stay on. |
| `B105`/`B106`/`B107` hardcoded_password | The secrets scanner owns this. It has the value and the identifier, so it can tell a credential from a placeholder; Bandit sees only a string next to a password-ish name, which is why it reports the emoji-table entry `"secret": "㊙"` as a hardcoded password. |

## Static analysis findings we drop after a second look

Two Bandit checks match a call by name and cannot tell the risky use from the
harmless one. Vemirix reads the code around each finding
(`app/scanners/python/triage.py`) and drops it only when that code shows it
is harmless. If the file cannot be read or parsed, the finding is kept.

| Check | Kept when | Dropped when |
|---|---|---|
| `B311` `random` module | The statement, or the function or class around it, names a secret (token, password, nonce, salt, session, reset, csrf, otp…); it draws from a `string.ascii_*`/`digits` alphabet; it asks for raw bits (`getrandbits`, `randbytes`); or it creates a `random.Random()` whose use cannot be seen. | None of those: retry jitter, load balancing, a placeholder colour. |
| `B506` `yaml.load` | Any loader that is not a safe one, or a loader the code picks at runtime. | The loader is `SafeLoader`/`CSafeLoader`/`BaseLoader`, including `getattr(yaml, "CSafeLoader", yaml.SafeLoader)`. |
| `B310` `urlopen` | No scheme check in the module. | The module compares a URL's `scheme` with `http`/`https`, or tests its `http(s)://` prefix, so `file:` and custom schemes are refused. |
| `B313`–`B320` XML parsing | The document is anything a caller could supply. | Every document parsed on the line is a string or path fixed in the code: a literal, `__file__`, a module constant assigned once, or `os.path`/`pathlib` joins of those. No attacker supplies the XML, so XXE does not apply. |

Measured on 14.10.2026 against 23 libraries this project installs (Redis,
SQLAlchemy, Jinja, pip, dnspython, uvicorn, WeasyPrint and others), Bandit
reported 300 findings. The skips above removed 27 (14 pickle imports, 7 XML
imports, 6 wildcard binds) and the second look dropped 50 of the 54 `B311`s,
none of which generated a secret: backoff jitter, picking a cluster node,
lorem-ipsum text, temp-file suffixes. The four kept are a random string from
`string.ascii_lowercase`, two WebSocket ping payloads from `getrandbits`, and
passlib's fallback `random.Random()`, which it uses for salts. None of the
`B314`s in that set parse a fixed path (WeasyPrint parses SVG it was handed),
so all five stay.

## Severity we override

Bandit's severities are generic defaults. Two are re-rated for a web service:

| Check | Bandit | Vemirix | Why |
|---|---|---|---|
| `B608` SQL injection | medium | **high** | SQL built by string interpolation is directly exploitable, and cross-tenant at minimum. |
| `B113` request without timeout | medium | **low** | A robustness concern, not a security boundary. It must not outrank injection. |

Overridden findings say so in their description.

## One finding per problem

A single hardcoded Stripe key can be detected four ways: the named Stripe
pattern, the generic `secret = "..."` rule, the entropy detector, and Bandit's
B105. They are one credential and one fix. Vemirix keeps the most specific
detector per (file, line) for credential findings, because that is the one that
names what to rotate.

This collapsing applies only to credentials. Two static-analysis findings on
one line are usually two different problems — `requests.get(url, verify=False)`
is both a TLS failure and a missing timeout, and fixing one should not hide the
other.

## Rules from the blind test (22.12.2026)

A buyer-style review ran the scanners on four public vulnerable apps outside
the corpus (`evals/external.json`) and found 15 of 22 labelled issues plus a
critical false alarm. The fixes are general rules, not patterns for those apps:

| Rule | Catches | Stays quiet for |
|---|---|---|
| `VX-PY-SSTI` | `render_template_string`, Jinja/Mako/Django `Template`, `Environment.from_string` compiling text that holds request input (critical) or is formatted from any runtime value (high) | values passed as template variables; `string.Template` |
| `VX-SSTI` | EJS, Pug, Handlebars, Nunjucks, lodash, ERB, Haml, Twig, Smarty, Velocity, FreeMarker, SpEL, Go templates, RazorEngine, when the *template* argument is built or tainted | input passed as data (`ejs.render(PAGE, { name })`) |
| `VX-PY-WEAK-KEY` | `SECRET_KEY`, `app.secret_key`, `config['JWT_SECRET_KEY']` and friends set to a literal of 15 characters or fewer | env lookups; modules that then load real config (`from_pyfile`, `from_envvar`) |
| `VX-JS-WEAK-SECRET` | `jwt.sign/verify`, `session({ secret })`, `cookieParser()` with a short literal | `process.env` values |
| Framework secret key | now also `app.secret_key = '...'`, `SECRET_KEY_<X>`, keys with a stray space | `'<%= SecureRandom.hex(64) %>'` and other key-making code |
| `VX-PY-JWT` | an unverified decode inside a function whose name says it verifies or authenticates, even when the module verifies elsewhere | Saleor-style peeks (`is_saleor_token`) |
| Shape checks | `is_numeric`, `ctype_digit`, `filter_var(..FILTER_VALIDATE_..)`, anchored `preg_match`, `/^..$/.test`, `Number.isInteger`, `net.isIP`, `.matches("^..$")`, `=~ /\A..\z/` clear a value, and values built only from cleared values | the check is branch-blind: a check on one path clears the name on later lines |

Noise check on the 13 repositories above (before/after diff of every finding):
no new findings on Flask (its tutorial loads real config), Saleor, NetBox,
MLflow, Superset, Zulip, Dispatch, Sentry self-hosted, awesome-compose or
Mastodon. New and real: Juice Shop's `cookieParser('kekse')` (and the same line
in its eight code-fix challenge snippets), PyGoat's two lab `app.secret_key`
values, DVNA's `secret: 'keyboard cat'`. After the change: 22 of 22, no false
alarm on DVWA's secure reference code.

## Rules from the second blind test (22.12.2026)

Eight more outside vulnerable apps (Python, Go, C#, Ruby, Node, Java/JSP; see
`evals/README.md`): 37 of 71 labelled issues before, 69 of 71 after, false
alarms 3 to 0. Every change is a bug class, not an app:

| Change | Catches | Stays quiet for |
|---|---|---|
| JSP pages read as Java (`polyglot/jsp.py`) | scriptlets and `<%= expr %>` (as `out.print`), so SQL, command, SSRF, path and XSS rules apply to `.jsp` | markup, directives, comments |
| `out.print(...)` is a response write | servlet and JSP XSS | `System.out`, values through `esc*()`/`encode*()`/`Encode.for*()` |
| Literal words are not variables | | `out.print("Enter a payee.")` no longer "uses" `payee` (non-interpolating literals only) |
| Branch defaults keep taint | `if term == "x" { term = "y" }` then `template.HTML(term)` | a value rebuilt from checked parts inside the check |
| Multi-line assignments | `q := fmt.Sprintf(`SELECT ...` / `..., uid)` carries `uid` | |
| `VX-SQL-RAW` | | Go `stmt.Exec/Query/QueryRow(args)`: arguments of a prepared statement |
| `VX-SQL` keyword case | `"INSERT into users..."` | Title Case prose |
| `@RequestBody` / `[FromBody]` objects | a DTO passed whole into a service (`rest.exchange(request.url)`) | `@PathVariable long id` and other typed scalars |
| `VX-WEAK-PASSWORD-HASH` (Go, Java, C#, Ruby, JS) | MD5/SHA-1 next to a password or reset token, inside `hashPassword`/`generate_token`, or in a hash helper some caller hands a password | cache keys, ETags, checksums; lines under `#pragma warning disable CA53xx`, `nosec`, `NOSONAR` |
| `VX-UNSIGNED-COOKIE-SESSION` (all incl. Python) | cookie → base64 → JSON → user, with no HMAC, signature or decryption step | Fernet, itsdangerous, JWT, Data Protection |
| `VX-CORS-CREDENTIALS` (C#, JS) | `AllowAnyOrigin()` + `AllowCredentials()` in one policy; `origin: true/'*'` + `credentials: true` in one object | the two in different branches or objects |
| `VX-XPATH` | XPath predicate literals spliced with values | constant predicates |
| `VX-JAVA-FORWARD` | `getRequestDispatcher(input)` | fixed paths |
| `VX-REFLECT`, `XmlSerializer(Type.GetType(x))` | class chosen by request input (Java, C#) | literal type names |
| `VX-JS-NOSQL-WHERE` | `$where` built from strings | constant code; only `Number()`-cast values spliced |
| `VX-JS-AUTOESCAPE-OFF`, `VX-PY-AUTOESCAPE-OFF` | `autoescape: false` (swig, nunjucks), `noEscape: true`, `autoescape=False` passed to aiohttp_jinja2 and other wrappers | Bandit's B701 still owns `jinja2.Environment` |
| `VX-JS-WEAK-SECRET` | `*Secret:` keys, and placeholder values nobody replaced (`..._here`, `changeme`, `your_...`) | `process.env` |
| `VX-RB-MASS` | `params[:user].to_unsafe_h` | |
| `VX-RB-XSS-VIEW` (`.erb` only) | `current_user.first_name.html_safe`, `raw(@post.body)` | literals, `.inspect.html_safe`, `to_json` |
| Framework secret key | Rails `config.secret_key_base = "..."`, `secret_token` | |
| Ignore rules | `config/env/*.js` is scanned again | `env/` only skipped when it holds `pyvenv.cfg` or `bin/activate` |
| .NET dependencies | `*.csproj`/`*.fsproj`/`*.vbproj` `PackageReference`, `Directory.Packages.props`, `packages.config` | floating (`1.*`) and range versions are reported as unresolved, never guessed |

Noise check against main on 12 real repositories (Juice Shop, Mastodon,
Jellyfin, eShopOnWeb, eladmin, halo, spring-petclinic, jpetstore-6,
gin-gonic/examples, gotify, Flask, NetBox): new findings only on Juice Shop
(its MD5 password hash and three `$where` injection challenges, plus the same
lines in its code-fix snippets) and one Jellyfin line storing a SHA-1 of a
listings-provider password. First versions also reported Jellyfin's CORS
policy (origin and credentials in different branches), Mastodon's MD5 cache
key (a helper called `perform`), a SHA-1 under `#pragma warning disable
CA5350` and Juice Shop's `Number()`-cast `$where`; all four are now quiet.

## Evidence is masked before storage

Credential material is redacted in `app/scanners/normalize.py` before a finding
reaches the database, the PDF, the API or any model prompt. Masking is
unconditional across every category. An earlier version masked only findings
filed under `secrets`, which meant Bandit's hardcoded-password checks (filed
under `auth`) persisted the raw source line — the password in clear text. If
you are extending the scanners, this is the one place that has to be right.

## Measuring all of this

`evals/` holds a labelled corpus and the harness that scores it:

```bash
make eval            # precision, recall, F1, duplicates per case
make eval-check      # non-zero exit on regression (used in CI)
```

Every rule on this page is represented by a case. Cases marked *provenance* in
`labels.json` were reduced from false positives found by scanning real
third-party packages, not invented — a benchmark that is easier than reality
reports a product that is better than reality.
