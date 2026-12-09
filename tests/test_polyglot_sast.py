"""
Unit tests for static analysis of JavaScript/TypeScript, Go, Java, Ruby, PHP
and C#.

The eval corpus (evals/corpus/sast_*) scores the rules end to end; these pin
the mechanics the rules rely on -- taint tracking, splice detection, exclusions
-- so a regex change that breaks one fails here with a readable name.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from app.scanners.base import IgnoreRules
from app.scanners.polyglot import SUPPORTED_LANGUAGES, PolyglotSASTScanner
from app.scanners.polyglot.context import FileContext
from app.scanners.python.sast import SASTScanner


def _scan(code: str, language: str, path: str = "src/app.x") -> list[str]:
    scanner = PolyglotSASTScanner(Path("."), ignore=IgnoreRules())
    return [f.extra["test_id"] for f in scanner.scan_text(code, language, path)]


# ── Taint tracking ────────────────────────────────────────────────────────────

def test_taint_flows_through_assignments():
    lines = [
        "const name = req.query.name;",
        "const target = path.join(dir, name);",
        "send(target);",
    ]
    ctx = FileContext("javascript", lines)
    assert ctx.tainted("send(target);", 3)


def test_sanitiser_clears_taint():
    lines = [
        'name := filepath.Base(r.URL.Query().Get("name"))',
        "http.ServeFile(w, r, filepath.Join(dir, name))",
    ]
    assert not FileContext("go", lines).tainted(lines[1], 2)


def test_reassignment_from_clean_value_clears_taint():
    code = "\n".join([
        "func A(w http.ResponseWriter, r *http.Request) {",
        '\tname := r.URL.Query().Get("name")',
        "\thttp.ServeFile(w, r, filepath.Join(dir, name))",
        "}",
        "func B(w http.ResponseWriter, r *http.Request) {",
        '\tname := "logo.png"',
        "\thttp.ServeFile(w, r, filepath.Join(dir, name))",
        "}",
    ])
    hits = PolyglotSASTScanner(Path("."), ignore=IgnoreRules()).scan_text(code, "go", "h.go")
    assert [f.line_start for f in hits] == [3]


def test_overwriting_a_tainted_name_is_not_a_use():
    lines = [
        'out, err := exec.Command("sh", "-c", "x "+r.FormValue("f")).Output()',
        'out, _ := exec.Command("git", "rev-parse", "HEAD").Output()',
    ]
    assert not FileContext("go", lines).tainted(lines[1], 2)


def test_go_error_results_are_not_tainted():
    lines = ['resp, err := http.Get(r.URL.Query().Get("u"))', "log.Println(err)"]
    assert not FileContext("go", lines).tainted(lines[1], 2)


def test_query_results_are_not_request_input():
    lines = ["const rows = await db.query(sql, [req.query.id]);", "res.send(rows);"]
    assert not FileContext("javascript", lines).tainted(lines[1], 2)


def test_framework_bound_parameters_are_sources():
    lines = ['public String get(@RequestParam("q") String term) {', "  run(term);"]
    assert FileContext("java", lines).tainted(lines[1], 2)


# ── Splice detection ──────────────────────────────────────────────────────────

@pytest.mark.parametrize(("language", "line", "expected"), [
    ("javascript", "q(`SELECT * FROM t WHERE a = '${term}'`)", True),
    ("javascript", "q(`SELECT * FROM ${TABLE} WHERE a = $1`, [term])", False),
    ("go", 'fmt.Sprintf("SELECT * FROM t WHERE a = \'%s\'", q)', True),
    ("java", '"SELECT * FROM t WHERE a = \'" + term + "\'"', True),
    ("php", '"SELECT * FROM $wpdb->posts WHERE ID = %d", $id', False),
    ("php", '"SELECT * FROM posts WHERE title = \'$term\'"', True),
    ("ruby", '"SELECT * FROM t WHERE a = \'#{name}\'"', True),
    ("csharp", '$"SELECT * FROM t WHERE a = \'{q}\'"', True),
])
def test_values_spliced_into_sql(language, line, expected):
    assert FileContext(language, [line]).dynamic(line, values_only=True) is expected


# ── Rules ─────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize(("language", "code", "rule"), [
    ("javascript", "https.Agent({ rejectUnauthorized: false })", "VX-JS-TLS"),
    ("javascript", 'jwt.verify(t, k, { algorithms: ["none"] })', "VX-JS-JWT-NONE"),
    ("go", "&tls.Config{InsecureSkipVerify: true}", "VX-GO-TLS"),
    ("java", 'Cipher.getInstance("DES")', "VX-JAVA-CIPHER"),
    ("ruby", "http.verify_mode = OpenSSL::SSL::VERIFY_NONE", "VX-RB-TLS"),
    ("ruby", "Document.new(params.require(:doc).permit!)", "VX-RB-MASS"),
    ("php", "$h = md5($password);", "VX-PHP-HASH"),
    ("php", "unserialize($_COOKIE['s']);", "VX-PHP-DESER"),
    ("csharp", "var f = new BinaryFormatter();", "VX-CS-DESER"),
])
def test_rule_fires(language, code, rule):
    assert rule in _scan(code, language)


@pytest.mark.parametrize(("language", "code"), [
    ("javascript", "const m = /^(\\d+)$/.exec(req.params.id);"),          # RegExp, not a shell
    ("javascript", "// exec(`rm -rf ${req.body.dir}`)"),                    # a comment
    ("javascript", "const colour = colours[Math.floor(Math.random() * 4)];"),
    ("go", 'out, _ := exec.Command("git", "rev-parse", "HEAD").Output()'),
    ("ruby", 'system("git", "log", "--", params[:path])'),                  # argv form
    ("ruby", "Rails.cache.read(key, raw: true)"),                           # raw: is not raw()
    ("php", "assert($this->registry !== null);"),
    ("php", "echo htmlspecialchars($_GET['q'], ENT_QUOTES, 'UTF-8');"),
    ("php", '$wpdb->query("ALTER TABLE `$table` ADD INDEX ( `$index` )");'),
    ("csharp", "var s = Path.Combine(dir, Path.GetFileName(Request.Query[\"f\"]));"),
])
def test_safe_forms_are_quiet(language, code):
    assert _scan(code, language) == []


def test_sql_severity_follows_request_input():
    scanner = PolyglotSASTScanner(Path("."), ignore=IgnoreRules())
    tainted = scanner.scan_text("q(`SELECT a FROM t WHERE b = '${req.query.b}'`)", "javascript", "a.js")
    internal = scanner.scan_text("q(`SELECT a FROM t WHERE b = '${state}'`)", "javascript", "a.js")
    assert [f.severity for f in tainted] == ["high"]
    assert [f.severity for f in internal] == ["medium"]


def test_one_flow_is_one_finding():
    code = "\n".join([
        "const target = path.join(DIR, req.params.name);",
        "res.download(target);",
    ])
    assert _scan(code, "javascript") == ["VX-JS-PATH"]


# ── Files and exclusions ──────────────────────────────────────────────────────

@pytest.mark.parametrize("rel", [
    "internal/h_test.go", "src/__tests__/a.ts", "src/a.spec.ts", "spec/models/user_spec.rb",
    "src/test/java/com/acme/AppTest.java", "db/migrate/001_init.rb", "public/app.min.js",
    "types/index.d.ts",
])
def test_test_and_generated_files_are_skipped(tmp_path: Path, rel: str):
    target = tmp_path / rel
    target.parent.mkdir(parents=True)
    target.write_text("const agent = new https.Agent({ rejectUnauthorized: false });\n"
                      "tls.Config{InsecureSkipVerify: true}\n")
    assert PolyglotSASTScanner(tmp_path).scan() == []


def test_vemirixignore_is_honoured(tmp_path: Path):
    (tmp_path / ".vemirixignore").write_text("legacy/\n")
    (tmp_path / "legacy").mkdir()
    (tmp_path / "legacy" / "client.go").write_text("x := &tls.Config{InsecureSkipVerify: true}\n")
    assert PolyglotSASTScanner(tmp_path).scan() == []


def test_coverage_gap_no_longer_lists_supported_languages(tmp_path: Path):
    for i in range(5):
        (tmp_path / f"m{i}.go").write_text("package m\n")
        (tmp_path / f"m{i}.rs").write_text("fn main() {}\n")
    gap = SASTScanner(tmp_path)._coverage_gap()
    assert gap is not None
    assert "Rust (5 files)" in gap.description
    assert "Go (" not in gap.description
    for name in SUPPORTED_LANGUAGES.values():
        assert name in gap.description          # named as covered


# ── Across files and function calls ───────────────────────────────────────────

def _repo(tmp_path: Path, files: dict[str, str]) -> list[tuple[str, str, int]]:
    for rel, code in files.items():
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(code)
    return [(f.extra["test_id"], f.file_path, f.line_start) for f in PolyglotSASTScanner(tmp_path).scan()]


def test_input_passed_to_another_file_reaches_its_sink(tmp_path: Path):
    found = _repo(tmp_path, {
        "src/routes.js": "app.get('/f', (req, res) => readUpload(req.query.name));\n",
        "src/storage.js": "export function readUpload(name) {\n  return fs.readFile(path.join(DIR, name));\n}\n",
    })
    assert found == [("VX-JS-PATH", "src/storage.js", 2)]
    finding = PolyglotSASTScanner(tmp_path).scan()[0]
    assert finding.extra["taint_origin"] == "passed into `readUpload()` from src/routes.js:1"
    assert "src/routes.js:1" in finding.description
    assert finding.extra["confidence"] == "medium"


def test_helper_returning_input_is_a_source(tmp_path: Path):
    found = _repo(tmp_path, {
        "internal/web/params.go": 'package web\n\nfunc Param(r *http.Request, k string) string {\n'
                                  "\treturn r.URL.Query().Get(k)\n}\n",
        "internal/web/proxy.go": 'package web\n\nfunc Proxy(w http.ResponseWriter, r *http.Request) {\n'
                                 '\tresp, _ := http.Get(Param(r, "url"))\n\tdefer resp.Body.Close()\n}\n',
    })
    assert found == [("VX-GO-SSRF", "internal/web/proxy.go", 4)]


def test_a_seeded_parameter_is_input_only_inside_its_function(tmp_path: Path):
    found = _repo(tmp_path, {
        "a.php": "<?php\nshow_file($_GET['f']);\n",
        "b.php": "<?php\nfunction show_file($name)\n{\n    readfile($name);\n}\n\n"
                 "function other()\n{\n    $name = CONFIG_DIR;\n    readfile($name);\n}\n",
    })
    assert found == [("VX-PHP-FILE", "b.php", 4)]


def test_typed_parameters_that_cannot_hold_text_are_not_seeded(tmp_path: Path):
    found = _repo(tmp_path, {
        "Api/Items.cs": "public class Items {\n"
                        "    public IActionResult Get([FromRoute] Guid id) => Content(_s.CachePath(id));\n}\n",
        "Svc/Store.cs": "public class Store {\n    public string CachePath(Guid id)\n    {\n"
                        '        return File.ReadAllText(Path.Combine(_root, $"{id}.json"));\n    }\n}\n',
    })
    assert found == []


def test_library_method_names_do_not_resolve_by_name(tmp_path: Path):
    found = _repo(tmp_path, {
        "src/routes.js": "app.post('/x', (req, res) => { res.send(req.body.msg); });\n",
        "src/mail.js": "export const mailer = {\n  send(msg) {\n    fs.writeFile(msg, '');\n  },\n};\n",
    })
    assert ("VX-JS-PATH", "src/mail.js", 3) not in found


def test_ambiguous_names_do_not_resolve(tmp_path: Path):
    body = "export function load(name) {\n  return fs.readFile(path.join(DIR, name));\n}\n"
    found = _repo(tmp_path, {
        "src/routes.js": "app.get('/f', (req, res) => loadReport(req.query.name));\n",
        "src/a/reports.js": body.replace("load(", "loadReport("),
        "src/b/reports.js": body.replace("load(", "loadReport("),
    })
    assert found == []


def test_flows_stop_after_two_calls(tmp_path: Path):
    found = _repo(tmp_path, {
        "src/a.js": "app.get('/f', (req, res) => hopOne(req.query.n));\n",
        "src/b.js": "export function hopOne(n) {\n  hopTwo(n);\n}\n",
        "src/c.js": "export function hopTwo(n) {\n  fs.readFile(n);\n  hopThree(n);\n}\n",
        "src/d.js": "export function hopThree(n) {\n  fs.readFile(n);\n}\n",
    })
    assert found == [("VX-JS-PATH", "src/c.js", 2)]


def test_a_function_named_like_a_sink_is_not_a_call_to_it(tmp_path: Path):
    found = _repo(tmp_path, {
        "a.php": "<?php\nlist_dir($_GET['d']);\n",
        "b.php": "<?php\nclass Dirs\n{\n    private static function scandir($path)\n    {\n"
                 "        return scandir($path);\n    }\n}\n"
                 "function list_dir($dir)\n{\n    return Dirs::scandir($dir);\n}\n",
    })
    assert ("VX-PHP-FILE", "b.php", 4) not in found


@pytest.mark.parametrize("language,code", [
    ("php", "<?php\n$tmp = $_FILES['doc']['tmp_name'];\n$bytes = file_get_contents($tmp);\n"),
    ("php", "<?php\n$s = esc_html($_GET['s']);\necho $s;\n"),
    ("php", "<?php\n$wpdb->get_var($wpdb->prepare($sql, $_GET['slug']));\n"),
    ("csharp", "var stream = AsyncFile.OpenRead(Request.Query[\"path\"]);\n"),
])
def test_quiet_forms_found_on_real_code(language, code):
    assert _scan(code, language) == []


# ── Botsmith false positives (14.10.2026) ─────────────────────────────────────

@pytest.mark.parametrize("call", [
    "const res = await fetch(`${BASE}/bot${req.body.token}/getMe`);",
    "const res = await fetch(`https://api.telegram.org/bot${req.body.token}/getMe`);",
    "const res = await fetch(BASE + '/bot' + req.body.token);",
])
def test_ssrf_needs_the_customer_to_choose_the_host(call):
    """The token reaches only the path of a request to a host written in the code."""
    code = f'const BASE = "https://api.telegram.org";\n{call}'
    assert "VX-JS-SSRF" not in _scan(code, "javascript")


@pytest.mark.parametrize("call", [
    "const res = await fetch(req.body.url);",
    "const res = await fetch(`https://${req.body.host}/x`);",
    # No slash after the constant's host: `@evil.test` in the input moves it.
    "const res = await fetch(`${BASE}${req.body.path}`);",
])
def test_ssrf_still_reported_when_the_host_can_move(call):
    code = f'const BASE = "https://api.telegram.org";\n{call}'
    assert "VX-JS-SSRF" in _scan(code, "javascript")


def test_prisma_tagged_template_binds_its_values():
    code = "\n".join([
        "const id = req.params.id;",
        "const rows = await prisma.$queryRaw<",
        "  { tag: string }[]",
        '>`SELECT tag FROM "Subscriber"',
        '  WHERE "botId" = ${id} ORDER BY tag`;',
        "const one = await sql`SELECT * FROM users WHERE id = ${id}`;",
    ])
    assert "VX-SQL" not in _scan(code, "javascript")


@pytest.mark.parametrize("line", [
    "const rows = await prisma.$queryRawUnsafe(`SELECT * FROM t WHERE name = '${req.query.q}'`);",
    "const rows = await pool.query(`SELECT * FROM t WHERE name = '${req.query.q}'`);",
    "const rows = await prisma.$queryRaw`SELECT * FROM t WHERE name = '${Prisma.raw(req.query.q)}'`;",
])
def test_untagged_or_raw_sql_templates_are_still_reported(line):
    assert {"VX-SQL", "VX-SQL-RAW"} & set(_scan(line, "javascript"))


def test_secret_fallback_is_reported_and_a_guard_clears_it():
    from app.scanners.polyglot.fallbacks import SecretFallbackScanner

    scanner = SecretFallbackScanner(Path("."), ignore=IgnoreRules())
    bad = "const secret = process.env.JWT_SECRET || 'dev_secret_change_me';"
    assert [f.line_start for f in scanner.scan_source(bad, "javascript", "server.ts")] == [1]
    guarded = "if (!process.env.JWT_SECRET) throw new Error('JWT_SECRET is required');\n" + bad
    assert scanner.scan_source(guarded, "javascript", "server.ts") == []
    assert scanner.scan_source("const port = process.env.PORT || '3000';", "javascript", "s.ts") == []
    assert scanner.scan_source("key = os.getenv('API_KEY', '')", "python", "s.py") == []
    assert scanner.scan_source("SECRET_KEY = os.environ.get('SECRET_KEY', 'insecure')", "python", "s.py")


# ── Eventdesk report (Dec 2026): multi-line JavaScript checks ────────────────

def _js(code: str) -> list[str]:
    return _scan(code, "javascript", "src/lib/x.js")


def test_recursive_merge_into_destination_is_prototype_pollution():
    merge = (
        "function merge(t, s) {\n"
        "  for (const k of Object.keys(s)) {\n"
        "    if (typeof s[k] === 'object') { t[k] = t[k] || {}; merge(t[k], s[k]); }\n"
        "    else t[k] = s[k];\n"
        "  }\n"
        "  return t;\n"
        "}\n"
    )
    assert "VX-JS-PROTO" in _js(merge)
    guarded = merge.replace("  for (", "  if (s.__proto__) return t;\n  for (")
    assert "VX-JS-PROTO" not in _js(guarded)
    clone = (
        "function clone(v) {\n"
        "  const out = {};\n"
        "  for (const k of Object.keys(v)) out[k] = clone(v[k]);\n"
        "  return out;\n"
        "}\n"
    )
    assert "VX-JS-PROTO" not in _js(clone)


def test_markup_around_unescaped_capture_is_xss():
    raw = "function md(t) {\n  return String(t).replace(/\\*(.+?)\\*/g, '<em>$1</em>');\n}\n"
    assert "VX-JS-HTMLGEN" in _js(raw)
    escaped = "function md(t) {\n  return escapeHtml(t).replace(/\\*(.+?)\\*/g, '<em>$1</em>');\n}\n"
    assert "VX-JS-HTMLGEN" not in _js(escaped)


@pytest.mark.parametrize(("regex", "found"), [
    ("/^([a-z0-9_.+-]+)*@x\\.com$/", True),
    ("/^(\\d+\\s?)+$/", True),
    ("new RegExp('^(\\\\w+)+$')", True),
    ("/^[a-z0-9]+(?:-[a-z0-9]+)*$/", False),
    ("/^\\d{4}-\\d{2}-\\d{2}$/", False),
    ("/([0-9]+)#/", False),
])
def test_nested_quantifier_is_redos(regex, found):
    assert ("VX-JS-REDOS" in _js(f"const RE = {regex};\n")) is found


def test_token_header_choosing_its_algorithm():
    code = (
        "const crypto = require('crypto');\n"
        "function verify(t) {\n"
        "  const [h, p, s] = t.split('.');\n"
        "  const header = JSON.parse(Buffer.from(h, 'base64url'));\n"
        "  const want = sign(header.alg, `${h}.${p}`);\n"
        "  return crypto.timingSafeEqual(Buffer.from(s), Buffer.from(want));\n"
        "}\n"
    )
    assert "VX-JS-JWT-ALG" in _js(code)
    pinned = code.replace("  const want", "  if (header.alg !== 'HS256') throw new Error('alg');\n  const want")
    assert "VX-JS-JWT-ALG" not in _js(pinned)


def test_mass_assignment_versus_allow_list_and_placeholders():
    code = (
        "const cols = columnsOf('users');\n"
        "const keys = Object.keys(req.body).filter((k) => cols.includes(k));\n"
        "const sets = keys.map((k) => `${k} = ?`).join(', ');\n"
        "db.prepare(`UPDATE users SET ${sets} WHERE id = ?`).run(...vals);\n"
        "const keys2 = Object.keys(req.body).filter((k) => EDITABLE.includes(k));\n"
        "const sets2 = keys2.map((k) => `${k} = ?`).join(', ');\n"
        "db.prepare(`UPDATE users SET ${sets2} WHERE id = ?`).run(...vals);\n"
        "const marks = ids.map(() => '?').join(', ');\n"
        "db.prepare(`SELECT * FROM t WHERE id IN (${marks})`).all(...ids);\n"
        "Object.assign(user, req.body);\n"
    )
    hits = [(f.extra["test_id"], f.line_start) for f in PolyglotSASTScanner(Path("."), ignore=IgnoreRules())
            .scan_text(code, "javascript", "src/r.js")]
    assert ("VX-JS-MASS", 4) in hits and ("VX-JS-MASS", 10) in hits
    assert not [h for h in hits if h[0] == "VX-SQL"]
    assert not [h for h in hits if h[0] == "VX-JS-MASS" and h[1] == 7]


@pytest.mark.parametrize(("line", "found"), [
    ("res.redirect(`/organizer/events/${event.id}`);", False),
    ("res.redirect('/pets/' + req.params.id);", False),
    ("res.redirect(req.query.next);", True),
    ("res.redirect(`/${req.query.next}`);", True),
    ("res.redirect(safeNext(req.query.next));", False),
])
def test_redirect_to_a_written_local_path_is_quiet(line, found):
    code = f"router.get('/x', (req, res) => {{\n  {line}\n}});\n"
    assert ("VX-JS-REDIRECT" in _js(code)) is found
