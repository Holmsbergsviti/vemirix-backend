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


# ── Redirects that cannot leave the site ─────────────────────────────────────

def test_redirect_to_fixed_relative_path_is_not_reported():
    code = "router.post('/c', (req, res) => {\n  res.redirect(`/events/${req.params.slug}#c`);\n});"
    assert "VX-JS-REDIRECT" not in _scan(code, "javascript")


def test_redirect_to_slash_plus_input_is_still_reported():
    # `"/" + "/evil.test"` is `//evil.test`, another host.
    code = "app.get('/r', (req, res) => {\n  res.redirect('/' + req.query.to);\n});"
    assert "VX-JS-REDIRECT" in _scan(code, "javascript")


def test_redirect_through_repository_validator_is_not_reported():
    code = "\n".join([
        "function safeNext(v) {",
        "  if (!v.startsWith('/') || v.startsWith('//')) return '/';",
        "  return v;",
        "}",
        "app.post('/login', (req, res) => {",
        "  const next = safeNext(req.body.next);",
        "  res.redirect(next);",
        "});",
        "app.post('/logout', (req, res) => {",
        "  const target = req.body.next;",
        "  res.redirect(target);",
        "});",
    ])
    hits = PolyglotSASTScanner(Path("."), ignore=IgnoreRules()).scan_text(code, "javascript", "auth.js")
    assert [(f.extra["test_id"], f.line_start) for f in hits] == [("VX-JS-REDIRECT", 11)]


# ── SQL placeholders and allow-lists ─────────────────────────────────────────

def test_placeholder_list_is_not_sql_injection():
    code = "\n".join([
        "const marks = ids.map(() => '?').join(', ');",
        "db.prepare(`SELECT * FROM t WHERE id IN (${marks})`).all(...ids);",
    ])
    assert "VX-SQL" not in _scan(code, "javascript")


def test_allow_listed_column_fragment_is_not_sql_injection():
    code = "\n".join([
        "const cols = Object.keys(input).filter((k) => ALLOWED.includes(k));",
        "const sets = cols.map((k) => `${k} = ?`).join(', ');",
        "db.prepare(`UPDATE users SET ${sets} WHERE id = ?`).run(...vals, id);",
    ])
    assert "VX-SQL" not in _scan(code, "javascript")


def test_unfiltered_column_fragment_is_still_sql_injection():
    code = "\n".join([
        "const cols = Object.keys(input);",
        "const sets = cols.map((k) => `${k} = ?`).join(', ');",
        "db.prepare(`UPDATE users SET ${sets} WHERE id = ?`).run(...vals, id);",
    ])
    assert "VX-SQL" in _scan(code, "javascript")


# ── New detectors ────────────────────────────────────────────────────────────

def test_jwt_algorithm_from_token_header():
    decoded = "const header = JSON.parse(atob(parts[0]));\nconst ok = verifySig(header.alg, data, sig);"
    written = "const header = { alg: 'HS256' };\nconst sig = sign(header.alg, data);"
    assert "VX-JWT-ALG-HEADER" in _scan(decoded, "javascript")
    assert "VX-JWT-ALG-HEADER" not in _scan(written, "javascript")
    assert "VX-JWT-ALG-HEADER" not in _scan("if (header.alg !== 'HS256') throw new Error('alg');", "javascript")


def test_jwt_public_key_without_algorithms():
    assert "VX-JS-JWT-KEYALG" in _scan("jwt.verify(token, publicKey);", "javascript")
    assert "VX-JS-JWT-KEYALG" not in _scan("jwt.verify(token, publicKey, { algorithms: ['RS256'] });", "javascript")
    assert "VX-JS-JWT-KEYALG" not in _scan("jwt.verify(token, publicKey, {\n  algorithms: ['RS256'],\n});", "javascript")
    assert "VX-JS-JWT-MIXED" in _scan("jwt.verify(t, k, { algorithms: ['HS256', 'RS256'] });", "javascript")


@pytest.mark.parametrize("line", [
    "const keys = Object.keys(req.body);",
    "await User.create(req.body);",
    "Object.assign(user, req.body);",
    "await User.findByIdAndUpdate(id, req.body);",
    "await repo.update({ ...req.body }, { where: { id } });",
])
def test_mass_assignment(line):
    assert "VX-JS-MASS" in _scan(line, "javascript")


@pytest.mark.parametrize("line", [
    "if (Object.keys(req.body).length === 0) return res.sendStatus(400);",
    "await User.create(_.pick(req.body, ['name', 'bio']));",
])
def test_mass_assignment_safe_forms(line):
    assert "VX-JS-MASS" not in _scan(line, "javascript")


def test_prototype_pollution_through_repository_merge():
    code = "\n".join([
        "function merge(target, source) {",
        "  for (const key of Object.keys(source)) {",
        "    if (typeof source[key] === 'object') merge(target[key] = target[key] || {}, source[key]);",
        "    else target[key] = source[key];",
        "  }",
        "  return target;",
        "}",
        "app.post('/prefs', (req, res) => res.json(merge(prefs, req.body)));",
        "app.post('/defaults', (req, res) => res.json(merge(prefs, DEFAULTS)));",
    ])
    hits = PolyglotSASTScanner(Path("."), ignore=IgnoreRules()).scan_text(code, "javascript", "a.js")
    assert [(f.extra["test_id"], f.line_start) for f in hits] == [("VX-JS-PROTO-MERGE", 8)]


def test_guarded_merge_is_not_reported():
    code = "\n".join([
        "function merge(target, source) {",
        "  for (const key of Object.keys(source)) {",
        "    if (key === '__proto__' || key === 'constructor') continue;",
        "    if (typeof source[key] === 'object') merge(target[key] = target[key] || {}, source[key]);",
        "    else target[key] = source[key];",
        "  }",
        "}",
        "app.post('/prefs', (req, res) => res.json(merge(prefs, req.body)));",
    ])
    assert "VX-JS-PROTO-MERGE" not in _scan(code, "javascript")


def test_lodash_merge_of_request_input():
    assert "VX-JS-PROTO" in _scan("_.merge(config, req.body);", "javascript")
    assert "VX-JS-PROTO" not in _scan("_.merge(config, DEFAULTS);", "javascript")


@pytest.mark.parametrize("regex", [
    r"^([a-zA-Z0-9_.+-]+)*@example\.com$",
    r"^(\d+\s?)+$",
    r"^(a+)+$",
    r"^(\w|\d)+$",
    r"^(a[a-z]+)*$",
])
def test_redos_nested_quantifiers(regex):
    from app.scanners.polyglot.structure import nested_quantifier
    assert nested_quantifier(regex)


@pytest.mark.parametrize("regex", [
    r"^[a-z0-9]+(?:-[a-z0-9]+)*$",
    r"^(\d+\.)*\d+$",
    r"^\d{4}-\d{2}-\d{2}$",
    r"^(\w+\s)*\w+$",
    r"^(?>a+)+$",
    r"^(a++)+$",
])
def test_redos_linear_patterns(regex):
    from app.scanners.polyglot.structure import nested_quantifier
    assert nested_quantifier(regex) is None


def test_redos_found_in_each_language():
    assert "VX-REDOS" in _scan("const RE = /^(a+)+$/;", "javascript")
    assert "VX-REDOS" in _scan('Pattern p = Pattern.compile("^(\\\\w+\\\\s?)+$");', "java")
    assert "VX-REDOS" in _scan("if (preg_match('/^(a+)+$/', $s)) {}", "php")
    assert "VX-REDOS" not in _scan('re := regexp.MustCompile(`^(a+)+$`)', "go")


def test_template_raw_output_resolved_against_bindings(tmp_path):
    (tmp_path / "lib").mkdir()
    (tmp_path / "views").mkdir()
    (tmp_path / "lib" / "fmt.js").write_text("\n".join([
        "const esc = (s) => String(s).replace(/[&<>\"']/g, (c) => `&#${c.charCodeAt(0)};`);",
        "function safeHtml(t) { return esc(t).split('\\n').map((p) => `<p>${p}</p>`).join(''); }",
        "function richHtml(t) { return String(t).replace(/\\*(.+?)\\*/g, '<b>$1</b>'); }",
        "module.exports = { safeHtml, richHtml };",
    ]))
    (tmp_path / "app.js").write_text("\n".join([
        "app.get('/p', (req, res) => res.render('page', {",
        "  intro: safeHtml(page.intro),",
        "  review: richHtml(page.review),",
        "  echo: req.query.q,",
        "}));",
    ]))
    (tmp_path / "views" / "page.ejs").write_text(
        "<%- include('header') %>\n<%- intro %>\n<%- review %>\n<%- echo %>\n<%= echo %>\n"
    )
    hits = PolyglotSASTScanner(tmp_path, ignore=IgnoreRules()).scan()
    raw = sorted(f.line_start for f in hits if f.extra["test_id"] == "VX-JS-XSS-TEMPLATE")
    assert raw == [3, 4]


# ── Second eventdesk-shaped case: other spellings of the same bugs ───────────

def test_token_header_named_head_picks_the_algorithm():
    code = (
        "function check(t) {\n"
        "  const [h, p] = t.split('.');\n"
        "  const head = JSON.parse(Buffer.from(h, 'base64url'));\n"
        "  return mac(head.alg, `${h}.${p}`);\n"
        "}\n"
        "function issue(c) {\n"
        "  const head = { alg: 'HS256' };\n"
        "  return mac(head.alg, c);\n"
        "}\n"
    )
    hits = [(f.extra["test_id"], f.line_start) for f in PolyglotSASTScanner(Path("."), ignore=IgnoreRules())
            .scan_text(code, "javascript", "src/t.js")]
    assert ("VX-JWT-ALG-HEADER", 4) in hits
    assert ("VX-JWT-ALG-HEADER", 8) not in hits


def test_body_keys_filtered_by_constant_allow_list_are_not_mass_assignment():
    code = (
        "const EDITABLE = ['name', 'bio', 'phone'];\n"
        "const a = Object.keys(req.body).filter((k) => EDITABLE.includes(k));\n"
        "const b = Object.keys(req.body).filter((k) => cols.includes(k));\n"
    )
    hits = [(f.extra["test_id"], f.line_start) for f in PolyglotSASTScanner(Path("."), ignore=IgnoreRules())
            .scan_text(code, "javascript", "src/r.js")]
    assert ("VX-JS-MASS", 3) in hits
    assert ("VX-JS-MASS", 2) not in hits


def test_own_merge_helper_reported_once_and_clone_stays_quiet(tmp_path):
    lib = tmp_path / "src" / "lib"
    lib.mkdir(parents=True)
    (lib / "merge.js").write_text(
        "function mergeDeep(target, source) {\n"
        "  for (const key of Object.keys(source)) {\n"
        "    if (typeof source[key] === 'object') { target[key] = target[key] || {}; mergeDeep(target[key], source[key]); }\n"
        "    else target[key] = source[key];\n"
        "  }\n"
        "  return target;\n"
        "}\n"
        "function cloneDeep(value) {\n"
        "  const out = {};\n"
        "  for (const key of Object.keys(value)) out[key] = cloneDeep(value[key]);\n"
        "  return out;\n"
        "}\n"
        "module.exports = { mergeDeep, cloneDeep };\n"
    )
    (tmp_path / "src" / "app.js").write_text(
        "const { mergeDeep, cloneDeep } = require('./lib/merge');\n"
        "app.post('/a', (req, res) => { mergeDeep(prefs, req.body); res.json(prefs); });\n"
        "app.post('/b', (req, res) => { res.json(cloneDeep(req.body)); });\n"
    )
    hits = sorted((f.extra["test_id"], f.file_path, f.line_start)
                  for f in PolyglotSASTScanner(tmp_path, ignore=IgnoreRules()).scan()
                  if "PROTO" in f.extra["test_id"])
    assert hits == [("VX-JS-PROTO-MERGE", "src/app.js", 2)]


# ── Stockroom report (Dec 2026): Spring interceptor tables and Java multi-line checks ──

def _java(code: str) -> list[tuple[str, int, str]]:
    scanner = PolyglotSASTScanner(Path("."), ignore=IgnoreRules())
    return [(f.extra["test_id"], f.line_start, f.severity)
            for f in scanner.scan_text(code, "java", "src/main/java/a/A.java")]


def test_empty_check_server_trusted_over_several_lines():
    code = (
        "class A {\n"
        "  X509TrustManager t = new X509TrustManager() {\n"
        "    public void checkServerTrusted(X509Certificate[] c, String a) {\n"
        "      // self-signed vendor\n"
        "    }\n"
        "  };\n"
        "  X509TrustManager d = new X509TrustManager() {\n"
        "    public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException {\n"
        "      delegate.checkServerTrusted(c, a);\n"
        "    }\n"
        "  };\n"
        "}\n"
    )
    hits = [h for h in _java(code) if h[0] == "VX-JAVA-TLS"]
    assert [h[1] for h in hits] == [3]


@pytest.mark.parametrize(("line", "found"), [
    ('log.warn("generated admin password: {}", password);', True),
    ('logger.debug("client for {} with {}", url, apiPassword);', True),
    ('log.info("password set from STOCKROOM_ADMIN_PASSWORD");', False),
    ('log.info("password is {} characters", password.length());', False),
    ('log.info("user {} changed password", user.username());', False),
    ('log.info("hash {}", passwordHash);', False),
])
def test_secret_written_to_log(line, found):
    assert ("VX-LOG-SECRET" in _scan(f"class A {{ void f() {{ {line} }} }}\n", "java")) is found


def test_parsing_a_uri_is_not_a_request():
    code = (
        "class A {\n"
        "  Object f(@RequestParam String url) throws Exception {\n"
        "    URI u = URI.create(url);\n"
        "    return u.getHost();\n"
        "  }\n"
        "  Object g(@RequestParam String url) throws Exception {\n"
        "    return client.send(HttpRequest.newBuilder(URI.create(url)).build(), handler);\n"
        "  }\n"
        "}\n"
    )
    hits = [h[1] for h in _java(code) if h[0] == "VX-JAVA-SSRF"]
    assert hits == [7]


def test_xxe_is_high_when_the_parsed_text_is_returned(tmp_path):
    src = tmp_path / "src" / "main" / "java" / "a"
    src.mkdir(parents=True)
    (src / "Import.java").write_text(
        "@RestController\nclass Import {\n"
        "  @PostMapping(\"/import\")\n"
        "  List<String> run(@RequestParam MultipartFile f) throws Exception {\n"
        "    Document d = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(f.getInputStream());\n"
        "    return List.of(d.getDocumentElement().getTextContent());\n"
        "  }\n}\n"
    )
    (src / "Quiet.java").write_text(
        "class Quiet {\n"
        "  int count(InputStream in) throws Exception {\n"
        "    return DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(in).getChildNodes().getLength();\n"
        "  }\n}\n"
    )
    hits = {f.file_path.rsplit("/", 1)[-1]: f.severity
            for f in PolyglotSASTScanner(tmp_path, ignore=IgnoreRules()).scan()
            if f.extra["test_id"] == "VX-JAVA-XXE"}
    assert hits == {"Import.java": "high", "Quiet.java": "medium"}


_GATE = (
    "class Gate implements HandlerInterceptor {\n"
    "  static final List<R> RULES = List.of(\n"
    "    new R(\"POST\", \"/api/stock/counts\", Role.CLERK),\n"
    "    new R(\"POST\", \"/api/stock/transfers\", Role.CLERK),\n"
    "    new R(\"POST\", \"/api/users\", Role.MANAGER),\n"
    "    new R(\"POST\", \"/api/notes/**\", Role.VIEWER));\n"
    "}\n"
)
_CONFIG = (
    "class Web implements WebMvcConfigurer {\n"
    "  public void addInterceptors(InterceptorRegistry registry) {\n"
    "    registry.addInterceptor(authInterceptor).addPathPatterns(\"/api/**\", \"/account/**\")\n"
    "        .excludePathPatterns(\"/api/login\");\n"
    "    registry.addInterceptor(csrfInterceptor).addPathPatterns(\"/api/**\").excludePathPatterns(\"/api/login\");\n"
    "    registry.addInterceptor(gate).addPathPatterns(\"/api/**\");\n"
    "  }\n}\n"
)


def _spring(tmp_path, controllers: dict[str, str]) -> list[tuple[str, str, int]]:
    src = tmp_path / "src" / "main" / "java" / "a"
    src.mkdir(parents=True)
    (src / "Role.java").write_text("enum Role { VIEWER, CLERK, MANAGER, ADMIN }\n")
    (src / "Gate.java").write_text(_GATE)
    (src / "Web.java").write_text(_CONFIG)
    for name, body in controllers.items():
        (src / f"{name}.java").write_text(body)
    return sorted((f.extra["test_id"], f.file_path.rsplit("/", 1)[-1], f.line_start)
                  for f in PolyglotSASTScanner(tmp_path, ignore=IgnoreRules()).scan())


def test_write_route_missing_from_role_table(tmp_path):
    hits = _spring(tmp_path, {
        "Stock": (
            "@RestController\n@RequestMapping(\"/api/stock\")\nclass Stock {\n"
            "  @PostMapping(\"/counts\")\n  void counts() {\n  }\n"
            "  @PostMapping(\"/transfers\")\n  void transfers() {\n  }\n"
            "  @PostMapping(\"/adjustments\")\n  void adjust() {\n  }\n"
            "  @PostMapping(\"/recount\")\n  void recount(CurrentUser me) {\n"
            "    if (!me.role().atLeast(Role.MANAGER)) throw new Forbidden();\n  }\n"
            "}\n"
        ),
        "Notes": (
            "@RestController\n@RequestMapping(\"/api/notes\")\nclass Notes {\n"
            "  @PostMapping\n  void add() {\n  }\n"
            "  @DeleteMapping(\"/{id}\")\n  void remove() {\n  }\n"
            "}\n"
        ),
    })
    assert [h for h in hits if h[0] == "VX-JAVA-AUTHZ-MISSING"] == [("VX-JAVA-AUTHZ-MISSING", "Stock.java", 10)]


def test_invite_role_chosen_by_caller(tmp_path):
    hits = _spring(tmp_path, {
        "Users": (
            "@RestController\n@RequestMapping(\"/api/users\")\nclass Users {\n"
            "  @PostMapping\n"
            "  Map<String, Object> invite(CurrentUser me, @Valid @RequestBody Invite body) {\n"
            "    long id = users.insert(body.username(), body.role());\n"
            "    return Map.of(\"id\", id);\n  }\n"
            "  @PostMapping(\"/checked\")\n"
            "  Map<String, Object> checked(CurrentUser me, @RequestBody Invite body) {\n"
            "    if (!body.role().atLeast(me.role())) throw new Forbidden();\n"
            "    long id = users.insert(body.username(), body.role());\n"
            "    return Map.of(\"id\", id);\n  }\n"
            "}\n"
        ),
    })
    assert [h for h in hits if h[0] == "VX-JAVA-ROLE-ESCALATION"] == [("VX-JAVA-ROLE-ESCALATION", "Users.java", 6)]


def test_form_routes_outside_csrf_interceptor(tmp_path):
    hits = _spring(tmp_path, {
        "Account": (
            "@Controller\n@RequestMapping(\"/account\")\nclass Account {\n"
            "  @PostMapping(path = \"/email\", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)\n"
            "  String email() {\n    return \"redirect:/account\";\n  }\n"
            "  @PostMapping(\"/password\")\n  String password() {\n    return \"redirect:/account\";\n  }\n"
            "}\n"
        ),
        "Login": (
            "@RestController\n@RequestMapping(\"/api\")\nclass Login {\n"
            "  @PostMapping(\"/login\")\n  void login() {\n  }\n"
            "}\n"
        ),
    })
    assert [h for h in hits if h[0] == "VX-JAVA-CSRF-GAP"] == [("VX-JAVA-CSRF-GAP", "Account.java", 4)]


@pytest.mark.parametrize(("check", "found"), [
    ("", True),
    ("    if (!Set.of(\"pdf\", \"png\").contains(ext)) throw new BadRequest();\n", False),
])
def test_upload_keeping_client_extension(tmp_path, check, found):
    src = tmp_path / "src" / "main" / "java" / "a"
    src.mkdir(parents=True)
    (src / "Files.java").write_text(
        "@RestController\nclass Up {\n"
        "  @PostMapping(\"/upload\")\n"
        "  String up(@RequestParam MultipartFile file) throws Exception {\n"
        "    String ext = StringUtils.getFilenameExtension(file.getOriginalFilename());\n"
        + check +
        "    file.transferTo(root.resolve(UUID.randomUUID() + \".\" + ext));\n"
        "    return \"ok\";\n  }\n}\n"
    )
    hits = [f for f in PolyglotSASTScanner(tmp_path, ignore=IgnoreRules()).scan() if f.extra["test_id"] == "VX-JAVA-UPLOAD"]
    assert bool(hits) is found


@pytest.mark.parametrize(("extra", "found"), [
    ("    .formLogin(Customizer.withDefaults())\n", True),
    ("    .httpBasic(Customizer.withDefaults())\n", False),
    ("    .formLogin(Customizer.withDefaults())\n    .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))\n", False),
])
def test_csrf_switched_off_with_browser_sessions(extra, found):
    code = (
        "class Sec {\n  SecurityFilterChain chain(HttpSecurity http) throws Exception {\n"
        "    return http.csrf(AbstractHttpConfigurer::disable)\n" + extra + "    .build();\n  }\n}\n"
    )
    assert ("VX-JAVA-CSRF-OFF" in _scan(code, "java")) is found


def test_route_without_preauthorize_among_annotated_siblings(tmp_path):
    src = tmp_path / "src" / "main" / "java" / "a"
    src.mkdir(parents=True)
    (src / "Users.java").write_text(
        "@RestController\n@RequestMapping(\"/api/users\")\nclass Users {\n"
        "  @PostMapping\n  @PreAuthorize(\"hasRole('ADMIN')\")\n  void create(@RequestBody User u) {\n  }\n"
        "  @DeleteMapping\n  @PreAuthorize(\"hasRole('ADMIN')\")\n  void delete(@RequestBody Set<Long> ids) {\n  }\n"
        "  @PutMapping(\"/{id}/disable\")\n  void disable(@PathVariable Long id) {\n  }\n"
        "  @PostMapping(\"/updatePass\")\n  void updatePass(@RequestBody PassVo vo) {\n  }\n"
        "  @PutMapping(\"/{id}/roles\")\n  void roles(@PathVariable Long id, @RequestBody User u) {\n"
        "    user.setRoles(u.getRoles());\n  }\n"
        "}\n"
    )
    hits = sorted((f.extra["test_id"], f.line_start) for f in PolyglotSASTScanner(tmp_path, ignore=IgnoreRules()).scan())
    assert ("VX-JAVA-AUTHZ-MISSING", 12) in hits
    assert ("VX-JAVA-AUTHZ-MISSING", 15) not in hits   # the caller's own password
    assert ("VX-JAVA-ROLE-ESCALATION", 20) in hits


@pytest.mark.parametrize(("extra", "found"), [
    ("", True),
    ("const upload2 = multer({ storage, fileFilter: imagesOnly });\n", False),
])
def test_multer_keeps_client_extension(extra, found):
    code = (
        "const storage = multer.diskStorage({\n"
        "  destination: 'public/uploads',\n"
        "  filename: (req, file, cb) => cb(null, Date.now() + path.extname(file.originalname)),\n"
        "});\n" + extra
    )
    assert ("VX-JS-UPLOAD" in _scan(code, "javascript", "src/upload.js")) is found
