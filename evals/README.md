# Vemirix quality harness

> *"Precision / false-positive rate on the benchmark set (the north star)."*
> — `ROADMAP.md`, Success metrics

This is that measurement. It runs the scanners against a corpus of labelled code
and reports how many real issues they found, how much noise they generated, and
how badly they duplicated themselves.

Nothing else in the repository answers the question *"did that change help?"*
Without it, tuning a regex or a Bandit skip-list is guesswork, and the Phase v3
triage agent would have no baseline to beat.

```bash
make eval              # score the corpus, print the report
make eval-check        # CI gate: non-zero exit on regression
python -m evals.run_eval --label /path/to/repo > labels.json
```

It drives `app.scanners` directly — no API, no database, no queue, no network.
It runs in CI in seconds.

---

## Headline numbers

Which number to quote depends on the question. Only the first row is a fair
answer to "how much does Vemirix find in code it has never seen?"

| What | Result | What it means |
|---|---|---|
| **First blind scan of 12 outside apps** (21-22.12.2026) | **52 of 93 issues found (56%)**, 5 false alarms on clean reference code | Apps written by other people, labelled before scanning, no rules changed yet. The honest accuracy figure. |
| Same 12 apps after general rule fixes (re-run 27.12.2026) | 91 of 93 (98%), 0 false alarms | The rules were improved after seeing these apps, so this is no longer blind. Shows the fixes held, not how unseen code will score. |
| In-house regression corpus (`evals/corpus`, CI gate) | 128 of 128, 0 false positives | Written alongside the rules, so 100% is expected by design. Proves a change broke nothing that used to work. Not an accuracy figure. |

The next honest number needs a new round of outside apps that nobody here has
looked at yet, scored before any rule is touched.

## Blind check on outside apps

`python -m evals.external` (`make eval-external`) clones public,
deliberately vulnerable apps that are not in the corpus (Vulnerable-Flask-App,
VAmPI, DVWA, dvws-node) at pinned commits and checks 22 labelled issues plus
files that must stay clean (DVWA's secure reference code). Labels live in
`external.json` and were written from a blind run on 21.12.2026, before any
rule was changed for them.

| Date | Labelled issues found | Clean-file false alarms |
|---|---|---|
| 21.12.2026, before | 15 of 22 | 2 (DVWA `impossible.php`, critical) |
| 22.12.2026, after the rules below | 22 of 22 | 0 |

**Round 2 (22.12.2026).** Eight more apps in six languages, labelled from each
app's docs and source before any scan: dvpwa and vulpy (Python; vulpy's
`good/` twin is the clean reference), govwa (Go), dvcsharp-api (C#),
railsgoat (Ruby), NodeGoat (Node), JavaVulnerableLab (Java servlets and JSP)
and DataDog's vulnerable-java-application (Spring). Labels now also name
vulnerable **dependencies** (`deps`): log4j-core 2.12.1, commons-collections
3.1, marked 0.3.5, gin 1.6.3, Newtonsoft.Json 11.0.2 and others.

| Date | Round 2 issues found | False alarms |
|---|---|---|
| 22.12.2026, before | 37 of 71 | 3 (Go prepared statements read as raw SQL) |
| 22.12.2026, after | 69 of 71 | 0 |

The before figure counts three label mistakes as found (a CWE-94 title for
`constantize`, a secrets finding whose title lacks the word "secret", an XXE
reported at the factory line rather than the parse); the raw first run said
33. One label was moved to where the scanner reports a bug it did not report
anywhere before the fix (railsgoat `to_unsafe_h`, line 39 not 45). Still
missed: Jinja `| safe` on stored text in vulpy, and a string-interpolated
`select("#{col}")` inside a Rails scope.

OSV is asked live; where `api.osv.dev` is unreachable (cloud sandboxes) the
dependency labels are checked against OSV's public data dumps
(`evals/osv_offline.py`, downloaded once per ecosystem).

What it still does not find, stated in `external.json`: VAmPI's object-level
authorization and mass-assignment flaws, which have no local code pattern.
Rules added for this check are general (template source built at runtime in
seven languages, guessable signing keys, unverified JWT decodes in a function
that claims to verify, shape checks such as `is_numeric` clearing input), and
were checked for noise on the 13 open-source repositories in
`docs/scanning.md`. Needs network; not part of the CI gate.

## Regression corpus baseline (CI gate, not an accuracy figure)

Recorded 09.12.2026 against `evals/corpus` and `evals/history` (23 cases, 128
labelled issues), secrets + SAST + git-history scanners.

| Metric | Value | Reading |
|---|---|---|
| **Precision** | **100%** | |
| **Recall** | **100%** | 128 of 128 corpus issues found. Expected: the corpus was written with the rules. |
| F1 | 100% | |
| Reports per issue | 1.00 | |
| True positives | 128 | |
| False negatives | 0 | |
| False positives | 0 | |
| Duplicates | 0 | |

The latest case, also from 09.12.2026, is `sast_java_fleetyard`, a Spring MVC
service shaped like the "stockroom" repository its owner checked by hand (2 of
8 found). It guards routes with hand-written interceptors: a write route missing
from the role table, an invite whose role the caller picks, settings forms
outside the CSRF interceptor, an upload keeping the client's extension, an XML
import that echoes parsed text (XXE now high), a multi-line empty
`checkServerTrusted` and a logged password, each beside a safe twin. Rules in
`docs/scanning.md` under *Spring applications and other cross-file Java checks*.

The case before it, from the same day, is `sast_node_tickets`, an Express + EJS app
shaped like the "eventdesk" repository a user checked Vemirix against. Before
the fix it scored 1 of 8 found and 4 false positives: there were no detectors
for template XSS, JWT algorithm confusion, mass assignment, prototype pollution
or ReDoS, and the redirect and SQL rules were pattern-only, so a validated
`next`, a fixed `/events/${slug}` path, a `?` placeholder list and column names
filtered against an allow-list were all reported. The new checks and the
placeholder and redirect handling are in `docs/scanning.md` under *Static
analysis outside Python*. On eventdesk itself the five missed classes are now
found and the seven false positives are gone.

A second case from the same report, `sast_js_eventdesk`, uses other shapes:
helpers named `mergeDeep`/`cloneDeep` (the clone copies into a fresh `{}` and
must stay quiet), a token header held in `head`, an ALL-CAPS allow-list before a
dynamic SET, and a sign-in redirect through `safeReturnTo()`.

The case before them, added on 08.12.2026, is `sast_flask_rentals`, a Flask rental app
shaped like the "toolshed" repository whose owner checked a Vemirix report
against six known vulnerabilities. Before the fix it scored 1 of 5 found and
1 false positive: the SQL injection was missed (the query is assembled from an
f-string fragment, so Bandit's B608 never sees a `SELECT`), the IDOR had no
rule, the SSRF went through a helper that only checks the scheme, the MD5
password hash was reported only as a generic weak hash, and the photo route was
reported as path traversal although its `<int:>` ID and server-made file name
carry no input. New rules `VX-PY-SQL` and `VX-PY-IDOR`, flow into same-file
helpers, and the password-hash relabel are in `docs/scanning.md` under
*Python request-flow checks*. The case was written with the fix, so it is a
regression guard; the outside check is the same 13 real repositories.

The baseline before it (29.10.2026, 19 cases, 102 issues) read 100% / 100%.

The rise is the seven misses that had been the work list since 13.10.2026:

- `sast_web`: SSRF, path traversal and an unverified JWT, now reported by
  `app/scanners/python/flows.py`, an `ast` pass beside Bandit that follows
  request input through assignments inside a function (rules `VX-PY-SSRF`,
  `VX-PY-PATH`, `VX-PY-JWT`).
- `secrets_infra`: an unquoted Compose password, a Django `SECRET_KEY`, a
  password in a `postgresql://` URL and an npm token, now covered by four new
  secrets rules.

The corpus cases were written before these rules, unlike the `sast_<lang>`
ones, so this is a real recall gain, but 100% is still a corpus of 102
issues, not a claim about the world. The outside check, 13 real repositories
before and after, is in `docs/scanning.md` under *Python request-flow checks*.

The baseline before it (14.10.2026) read 100% precision and 93.1% recall.

The case added on 14.10.2026 is `sast_node_api`, a Fastify + Prisma API shaped like Botsmith,
whose owner checked a Vemirix report by hand. Before the fix it scored 3 false
positives and 1 miss out of 3 issues: both Telegram calls reported as SSRF
(the host is fixed; the token only reaches the path), Prisma's `$queryRaw`
tagged template reported as SQL injection (Prisma binds every `${}`), and the
JWT secret falling back to `'dev_secret_change_me'` missed. It now scores
100%. Like the other `sast_<lang>` cases it was written with the fix, so it is
a regression guard; the outside check is in `docs/scanning.md`. The
dependency side of the same report (one finding per package, dev-only and
browser-only judgement, end-of-life frameworks) needs OSV and is covered by
`tests/test_deps_monorepo.py` instead.

The baseline before it (14.10.2026, 18 cases, 99 issues) read 100% precision
and 92.9% recall.

That baseline's rise was the five `sast_web` false positives, all Bandit: two bare imports
(`B403`, `B405`) and a container binding `0.0.0.0` (`B104`) are now skipped,
and `random` for an avatar colour (`B311`) and parsing the service's own
config (`B314`) are dropped after reading the code around them. The rules are
written to be general, and their effect on 23 real libraries is recorded in
`docs/scanning.md` under *Static analysis findings we drop after a second
look*. Precision of 100% here means the work list is now the seven misses,
not that the scanner is quiet everywhere: the corpus only has five Python
traps of this kind.

The baseline before it (13.10.2026, 18 cases, 99 issues) read 94.8% precision
and 92.9% recall.

That baseline's rise was `sast_crossfile`: request input read in one file and misused in
another, once per polyglot language, with traps for the shapes that made
cross-file tracking noisy on real code (a `Guid` or `long` parameter, a
library-style method name, PHP's upload temp path). It scores 100% and was
written with the feature, so it is a regression guard like the `sast_<lang>`
cases; without cross-file tracking it finds none of its 7. The real-repository
check is in `docs/scanning.md`.

The baseline before it (13.10.2026, 17 cases, 92 issues) read 94.4% precision
and 92.4% recall.

Its small rise was the two git-history cases, which score 100% and were written
with the scanner, so they are regression guards like the `sast_<lang>` cases
below. Without history scanning, `history_removed` misses 3 of its 5.

The baseline before them (13.10.2026, 15 cases, 87 issues) read 94.1% precision
and 92.0% recall.

**Read the jump with care.** It comes from six new cases (`sast_js`, `sast_go`,
`sast_java`, `sast_ruby`, `sast_php`, `sast_csharp`) added with static analysis
for those languages, and they score 100%. They were written alongside the rules,
which is exactly the condition this file warns about below: they pin behaviour
and catch regressions, they do not measure accuracy on code nobody tuned for.
The Python and secrets numbers underneath are unchanged — the same 7 misses and
5 false positives are still the work list.

The outside check for the new rules was a run over real repositories, recorded
in `docs/scanning.md` under *Static analysis outside Python*. Sampling those
results drove most of the precision work in the rules; a labelled case built
from one of those repositories, pinned to a commit, is the next step.

Severity disagreements the new cases surface, left as they are on purpose:
`BinaryFormatter` and Go's `ParseUnverified` are rated high where the label says
critical, because whether the payload is the request body or the token is
trusted for identity is decided on another line; `permit!` is medium where the
label says high.

The previous baseline (13.10.2026, 9 cases, 28 issues) read 80.8% precision and
75.0% recall.

The previous baseline read 100% on every metric. That was not a finished
scanner; it was a corpus of 15 issues that the signal-quality work had been
tuned against until it passed. Two cases added on 13.10.2026 are written from
how credentials and injection actually show up in deployed services, not from
what the scanners already handle:

- **`secrets_infra`** misses 4 of 6: an unquoted password in a Compose file, a
  Django `SECRET_KEY`, a password inside a `postgresql://` URL, and an npm token
  in `.npmrc`. The generic pattern needs a quoted value next to a keyword, and
  none of these has both.
- **`sast_web`** misses SSRF, path traversal and an unverified JWT (Bandit has
  no rule for any of them), and reports five things that are fine: two bare
  imports, `random` for a cosmetic choice, parsing the service's own config,
  and a container binding `0.0.0.0`. It also rates `pickle.loads` on a request
  body as medium.

Those seven misses and five false positives were the work list; the five
false positives were fixed on 14.10.2026. The three
Bandit-blind classes are also the clearest statement of what the Phase v3
agent has to do that pattern matching cannot.

**Earlier history.** The first run, on 18.09.2026, scored 56.2% precision and
90.0% recall on a smaller corpus. An earlier draft of that corpus used
low-entropy placeholder keys like `sk_live_EXAMPLEEXAMPLE...` and scored 69%
precision; making the fixtures structurally faithful dropped it thirteen
points. Same lesson both times: **a benchmark that is easier than reality
reports a product that is better than reality.**

---

## Scoring the triage agent

```bash
make eval-agent                          # needs ANTHROPIC_API_KEY or OPENAI_API_KEY
python -m evals.run_eval --agent --provider anthropic --profile balanced --json agent.json
```

`--agent` runs the scanners, then the AI triage agent (`app/ai/agent/`) on each
case's checkout, and scores what is left reported. Findings the agent rules not
exploitable are scored separately, as its own record: a dismissed trap is
printed as `dismissed trap`, a dismissed real issue as `DISMISSED A REAL
ISSUE`, the one mistake it must not make. The summary adds the prompt version,
turns and tokens spent.

The agent's numbers live in `evals/agent_baseline.json`, apart from the
scanners', and CI does not gate on them: a run calls a model, costs money and
needs a key, and a model update can move the result with no change here. Run it
by hand, or from the *Agent eval* workflow (manual, needs the
`ANTHROPIC_API_KEY` repository secret), before and after changing the prompt or
the tools, and record the baseline with `--agent --update-baseline` and the
reason in the commit, as for the scanners.

What it can move on the current corpus: the three `sast_web` misses (SSRF, path
traversal, unverified JWT) are its candidates. The four `secrets_infra` misses
are credentials, which the agent is never asked about; they stay on the
secrets scanner's work list. With every scanner trap already quiet, the
precision it can show here is in not dismissing real findings; the dismissals
that matter will come from real repositories.

---

## What the first run found

Five concrete defects, each reproducible by running the harness.

### 1. Confidence is never wired through — every finding scores 0.8

`normalize()` reads `raw.confidence`, but no scanner ever assigns it. Both
scanners pass their real confidence in `extra={"confidence": ...}`, which nothing
reads. `_map_confidence()` in `normalize.py` is dead code.

So `Finding.confidence` is the dataclass default, 0.8, for every finding ever
produced — and `compute_risk_score()`'s confidence scaling can therefore never
trigger. The confidence column in the web UI is decoration.

### 2. Fingerprints include the scanner name, so cross-scanner dedupe cannot work

`RawFinding.fingerprint()` hashes `scanner | category | title | file | line`.
Two scanners finding the same problem produce different fingerprints by
construction. In `secrets_live`, one Stripe key is reported three times — by the
pattern matcher, by the entropy check, and by Bandit's B105 — and all three
survive normalization.

The README claims deduplication across scanners. It deduplicates within a
scanner only.

### 3. The secrets scanner has no test-directory exclusion

The SAST scanner excludes `tests/`, `migrations/` and friends. The secrets
scanner excludes nothing but `.git`, `__pycache__` and virtualenvs.

`secrets_traps/tests/test_billing.py` is therefore reported **critical** for a
key that is `sk_test_` (explicitly test mode), named `FAKE_STRIPE_KEY`, inside a
`tests/` directory. Three independent signals it is not live, none of them used.

### 4. `vendor/` is not excluded from SAST, and the safe form of a call is flagged

Two separate precision leaks in `sast_traps`:

- The exclude list covers `node_modules` but not `vendor/`.
- Bandit's **B603** and **B607** fire on `subprocess.run([...])` — the *correct*,
  non-shell form. The tool flags the fix for the thing it just told you to fix.
  These belong in the `--skip` list next to B101 and B404.

### 5. Severity is miscalibrated at both ends

| Finding | Should be | Reported |
|---|---|---|
| SQL injection via f-string (B608) | high | **medium** |
| `requests.get` without a timeout (B113) | low | **medium** |

The most exploitable issue in the corpus is ranked level with a robustness nit,
and below MD5 usage. Since the risk score weights severity, this propagates
straight into the headline 0–100 number.

### Not a defect, but worth knowing

Private keys in `.pem` files are invisible: `_SCAN_EXTENSIONS` has no `.pem`,
so `secrets_live/app/keys.pem` is never opened. That is the single false
negative in the baseline.

---

## How scoring works

Five outcomes, and the fifth is the one that keeps the harness honest.

| Outcome | Meaning |
|---|---|
| **true positive** | A labelled issue was reported. |
| **false negative** | A labelled issue was missed. |
| **false positive** | A labelled **trap** was reported — code asserted to be fine. |
| **duplicate** | An extra report of an issue already counted. |
| **unlabelled** | A report matching neither an expectation nor a trap. |

`unlabelled` is deliberately **not** counted against precision. A finding nobody
has judged is unjudged, not wrong. Counting it as a false positive would reward
a scanner for staying quiet about things the labeller had not considered — which
is precisely the bias that makes a benchmark lie to you. Unlabelled findings are
printed for triage, and labelling them is how the corpus grows.

---

## The corpus

Each case is a small repository with a `labels.json` beside it.

| Case | Purpose |
|---|---|
| `secrets_live` | Four genuine committed credentials. Measures recall and duplication. |
| `secrets_traps` | Fixtures, placeholders, docs samples, content hashes. **Measures precision.** |
| `sast_real` | Injection, shell execution, weak crypto, disabled TLS verification. |
| `sast_traps` | Vendored code, migrations, tests, and correctly-written equivalents. |
| `secrets_go`, `secrets_js` | Per-language credentials and fixtures for the multi-ecosystem scanner. |
| `entropy_traps` | Identifiers and digests that are high-entropy but not secret. |
| `secrets_infra` | Credentials in Compose, Django settings, connection URLs, `.npmrc`, `.tfvars` and shell scripts, plus look-alike traps. |
| `sast_web` | A Flask service with deserialisation, SQL, SSRF, path traversal and JWT flaws, plus safe look-alikes. |
| `sast_js`, `sast_go`, `sast_java`, `sast_ruby`, `sast_php`, `sast_csharp` | One small service per language: injection, SSRF, traversal, XSS, redirects, deserialization, TLS and crypto flaws, each beside its safe form, plus a test file that must stay quiet. Written with the rules; regression guards. |
| `history_removed` (in `evals/history/`) | Credentials removed, moved and rotated across commits. Removed ones must come from git history once each; ones still in the code must not be reported again from history. |
| `history_traps` (in `evals/history/`) | Documented example keys, test fixtures, a random-looking salt and vendored code, all later deleted. History must stay quiet about them. |

A git repository cannot be committed inside this one, so history cases are a
JSON file with a `commits` list (each a message and a map of path to content,
`null` to delete) next to the usual `expected` and `traps`. The harness replays
the commits into a temporary repository, then runs the checkout scanners and the
history scanner together, the way the worker does. Lines in a history label are
the line in the commit that added the credential.

The trap cases matter more than the true-positive cases. Any scanner can find a
hardcoded key; what decides whether a team keeps the tool switched on is whether
it stays quiet about the four hundred things that merely look like one.

### Label format

```json
{
  "expected": [
    {"id": "sql-injection", "file": "app/queries.py", "line": 9,
     "category": "sast", "severity": "high",
     "match": "hardcoded_sql",
     "note": "Request parameter interpolated into SQL."}
  ],
  "traps": [
    {"id": "test-fixture-stripe", "file": "tests/test_billing.py",
     "note": "sk_test_ in a tests/ directory named FAKE_STRIPE_KEY."}
  ]
}
```

- `line` is matched within ±2 — scanners disagree by a line about where a
  multi-line statement starts, and penalising that measures the line number
  rather than the detection.
- `match` is an optional substring of the finding title, needed only when two
  distinct issues share a line.
- A trap with no `line` means *nothing in this file is a finding*.
- `severity` is **your judgement of exploitability**, not a restatement of what
  the linter said. Disagreements are reported separately and are a signal in
  their own right.

---

## Growing it with real repositories

Synthetic cases pin down behaviour; they cannot tell you what your scanners do
against real code. The intended next step — the one the learning plan opens with
— is roughly fifty hand-labelled findings from repositories you know.

```bash
python -m evals.run_eval --label ~/code/some-python-service > /tmp/labels.json
```

That emits every finding as an `expected` entry. Then, for each one, make the
call a security engineer would make: *is this exploitable in this codebase?* If
yes, keep it and set the severity you would defend in review. If no, move the
whole entry to `traps` and write down **why** it is wrong — that sentence is the
most valuable thing in the file, because it is the reasoning a triage agent will
later have to reproduce.

Drop the result in `evals/corpus/<name>/labels.json` beside a checkout pinned to
a commit.

---

## The CI gate

`make eval-check` compares against `evals/baseline.json` and fails if precision,
recall or F1 fall, or if false positives or duplicates rise. Tolerance is zero:
the corpus is deterministic, so any movement is a real behaviour change.

When a change improves things, re-run with `--update-baseline` and say why in the
commit message. The baseline is a record of what the scanners did on a given
day, and it should only ever move deliberately.
