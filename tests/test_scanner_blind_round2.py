"""
Rules and mechanics added after the second blind test on outside vulnerable
apps (evals/external.json, round 2). Each case is a minimal form of the bug
class, written fresh here, plus the safe twin the rule must stay quiet on.
"""
from __future__ import annotations

from pathlib import Path

from app.scanners.base import IgnoreRules
from app.scanners.ecosystems import parse_manifest
from app.scanners.polyglot import PolyglotSASTScanner
from app.scanners.polyglot.authn import unsigned_cookie_sessions
from app.scanners.polyglot.context import FileContext
from app.scanners.polyglot.jsp import as_java


def _ids(code: str, language: str, path: str = "src/app.x") -> list[str]:
    scanner = PolyglotSASTScanner(Path("."), ignore=IgnoreRules())
    return [f.extra["test_id"] for f in scanner.scan_text(code, language, path)]


def _repo_ids(tmp_path: Path, files: dict[str, str]) -> list[tuple[str, int, str]]:
    for rel, text in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text)
    return [
        (f.file_path, f.line_start, f.extra["test_id"])
        for f in PolyglotSASTScanner(tmp_path, ignore=IgnoreRules()).scan()
    ]


# ── Taint mechanics ───────────────────────────────────────────────────────

def test_words_inside_plain_string_literals_are_not_variable_uses():
    lines = ['String payee = request.getParameter("payee");', 'out.print("Enter a payee.");']
    assert not FileContext("java", lines).tainted(lines[1], 2)
    js = ["const id = req.query.id;", "const t = `order ${id}`;", "log('id')"]
    ctx = FileContext("javascript", js)
    assert ctx.tainted(js[1], 2) and not ctx.tainted(js[2], 3)


def test_a_default_set_in_one_branch_does_not_clear_taint():
    code = "\n".join([
        "func h(w http.ResponseWriter, r *http.Request) {",
        '\tterm := r.FormValue("term")',
        '\tif term == "sql injection" {',
        '\t\tterm = "sqli"',
        "\t}",
        "\tdata[\"t\"] = template.HTML(term)",
        "}",
    ])
    assert "VX-GO-XSS" in _ids(code, "go")


def test_multi_line_assignment_carries_input():
    code = "\n".join([
        "func q(uid string) {",
        "\tsql := fmt.Sprintf(`SELECT name",
        "\t\tFROM users WHERE id=%s`, uid)",
        "\trows, _ := db.Query(sql)",
        "}",
        "func h(w http.ResponseWriter, r *http.Request) {",
        '\tq(r.FormValue("id"))',
        "}",
    ])
    assert "VX-SQL-RAW" in _ids(code, "go")


def test_prepared_statement_arguments_are_parameters():
    code = "\n".join([
        "func h(w http.ResponseWriter, r *http.Request) {",
        '\tname := r.FormValue("name")',
        '\tstmt, _ := db.Prepare("SELECT id FROM users WHERE name = ?")',
        "\tstmt.QueryRow(name)",
        "}",
    ])
    assert "VX-SQL-RAW" not in _ids(code, "go")


def test_request_body_object_is_followed_into_a_service(tmp_path: Path):
    found = _repo_ids(tmp_path, {
        "src/main/java/a/Ctl.java": (
            "class Ctl {\n"
            "  public String fetch(@RequestBody FetchRequest request) {\n"
            "    return svc.fetchUrl(request);\n"
            "  }\n"
            "}\n"
        ),
        "src/main/java/a/Svc.java": (
            "class Svc {\n"
            "  public String fetchUrl(FetchRequest request) {\n"
            "    return rest.exchange(request.url, HttpMethod.GET, null, String.class).getBody();\n"
            "  }\n"
            "}\n"
        ),
    })
    assert ("src/main/java/a/Svc.java", 3, "VX-JAVA-SSRF") in found


def test_path_variable_of_a_number_type_is_still_not_followed(tmp_path: Path):
    found = _repo_ids(tmp_path, {
        "src/main/java/a/Ctl.java": (
            "class Ctl {\n"
            "  public byte[] get(@PathVariable long id) {\n"
            "    return svc.read(id);\n"
            "  }\n"
            "}\n"
        ),
        "src/main/java/a/Svc.java": (
            "class Svc {\n"
            "  public byte[] read(long id) {\n"
            "    return Files.readAllBytes(Paths.get(\"/data\", id + \".pdf\"));\n"
            "  }\n"
            "}\n"
        ),
    })
    assert not [f for f in found if f[2] == "VX-JAVA-PATH"]


# ── JSP ───────────────────────────────────────────────────────────────────

def test_jsp_keeps_line_numbers_and_prints_expressions():
    page = '<html>\n<%@ page import="java.io.*" %>\n<% String q = request.getParameter("q"); %>\n<b><%= q %></b>\n'
    java = as_java(page)
    assert java.count("\n") == page.count("\n")
    assert "out.print(q);" in java.splitlines()[3]
    assert "page import" not in java


def test_jsp_pages_are_scanned_as_java(tmp_path: Path):
    found = _repo_ids(tmp_path, {
        "web/search.jsp": '<% String k = request.getParameter("k"); %>\nResults for <%= k %>\n',
        "web/ping.jsp": '<%\n String h = request.getParameter("h");\n'
                        ' new ProcessBuilder("/bin/sh", "-c", "ping " + h).start();\n%>\n',
        "web/safe.jsp": '<% String k = request.getParameter("k"); %>\n<%= esc(k) %>\n',
    })
    assert ("web/search.jsp", 2, "VX-JAVA-XSS") in found
    assert ("web/ping.jsp", 3, "VX-JAVA-CMD") in found
    assert not [f for f in found if f[0] == "web/safe.jsp"]


# ── New rules ─────────────────────────────────────────────────────────────

def test_sql_keyword_in_capitals_with_lower_case_rest():
    code = 'stmt.executeUpdate("INSERT into users(name) values (\'" + user + "\')");'
    assert "VX-SQL" in _ids(code, "java")
    assert "VX-SQL" not in _ids('label = "Insert into post: " + name;', "java")


def test_xpath_predicate_built_from_strings():
    code = 'String x = "/users/user[username=\'" + user + "\' and password=\'" + pass + "\']/name";'
    assert "VX-XPATH" in _ids(code, "java")
    assert "VX-XPATH" not in _ids('String x = "/users/user[@active=\'true\']";', "java")


def test_request_forward_to_a_chosen_path():
    code = 'String loc = request.getParameter("location");\nrequest.getRequestDispatcher(loc).forward(request, response);'
    assert "VX-JAVA-FORWARD" in _ids(code, "java")
    assert "VX-JAVA-FORWARD" not in _ids('request.getRequestDispatcher("/home.jsp").forward(request, response);', "java")


def test_class_chosen_by_request_input():
    assert "VX-REFLECT" in _ids('String t = request.getParameter("t");\nObject o = Class.forName(t).newInstance();', "java")
    assert "VX-CS-DESER" in _ids("var s = new XmlSerializer(Type.GetType(typeName));", "csharp")
    assert "VX-CS-DESER" not in _ids('var s = new XmlSerializer(Type.GetType("App.Product"));', "csharp")


def test_mongodb_where_built_from_strings():
    assert "VX-JS-NOSQL-WHERE" in _ids("const t = req.query.t;\ncol.find({ $where: `this.x > '${t}'` });", "javascript")
    assert "VX-JS-NOSQL-WHERE" not in _ids("const n = Number(req.query.n);\ncol.find({ $where: 'this.x == ' + n });", "javascript")
    assert "VX-JS-NOSQL-WHERE" not in _ids("col.find({ $where: 'this.a > this.b' });", "javascript")


def test_template_autoescape_switched_off():
    assert "VX-JS-AUTOESCAPE-OFF" in _ids("swig.setDefaults({ autoescape: false });", "javascript")
    assert "VX-JS-AUTOESCAPE-OFF" not in _ids("nunjucks.configure('views', { autoescape: true });", "javascript")


def test_placeholder_secret_nobody_replaced():
    assert "VX-JS-WEAK-SECRET" in _ids('module.exports = { cookieSecret: "session_cookie_secret_key_here" };', "javascript")
    assert "VX-JS-WEAK-SECRET" not in _ids("module.exports = { cookieSecret: process.env.COOKIE_SECRET };", "javascript")


def test_rails_unsafe_params_hash_and_raw_view_output():
    assert "VX-RB-MASS" in _ids("attrs = params[:user].to_unsafe_h\nuser.update(attrs)", "ruby")
    view = "<span><%= current_user.first_name.html_safe %></span>\n<%= '<i>ok</i>'.html_safe %>\n<%= \"/u.json\".inspect.html_safe %>"
    hits = PolyglotSASTScanner(Path("."), ignore=IgnoreRules()).scan_text(view, "ruby", "app/views/a.html.erb")
    assert [(f.line_start, f.extra["test_id"]) for f in hits] == [(1, "VX-RB-XSS-VIEW")]
    assert "VX-RB-XSS-VIEW" not in _ids("x = current_user.name.html_safe", "ruby", "app/helpers/a.rb")


def test_fast_digest_for_passwords_and_reset_tokens(tmp_path: Path):
    found = _repo_ids(tmp_path, {
        "user.go": (
            "func login(r *http.Request) {\n"
            '\tpass := Md5Sum(r.FormValue("password"))\n'
            "\tcheck(pass)\n"
            "}\n"
            "func Md5Sum(text string) string {\n"
            "\th := md5.New()\n"
            "\th.Write([]byte(text))\n"
            "\treturn hex.EncodeToString(h.Sum(nil))\n"
            "}\n"
        ),
        "etag.go": (
            "func etag(body []byte) string {\n"
            "\tsum := md5.Sum(body)\n"
            "\treturn hex.EncodeToString(sum[:])\n"
            "}\n"
        ),
        "User.cs": (
            "class User {\n"
            "  static string getHashedPassword(string p) {\n"
            "    var md5 = MD5.Create();\n"
            "    return Hex(md5.ComputeHash(Encoding.ASCII.GetBytes(p)));\n"
            "  }\n"
            "}\n"
        ),
        "reset.rb": "def generate_token(id, email)\n  hash = Digest::MD5.hexdigest(email)\n  \"#{id}-#{hash}\"\nend\n",
        "Cache.java": (
            "class Cache {\n"
            "  String key(String url) throws Exception {\n"
            '    MessageDigest md = MessageDigest.getInstance("MD5");\n'
            "    md.reset();\n"
            "    return hex(md.digest(url.getBytes()));\n"
            "  }\n"
            "}\n"
        ),
    })
    hits = sorted((f, line) for f, line, rule in found if rule == "VX-WEAK-PASSWORD-HASH")
    assert hits == [("User.cs", 3), ("reset.rb", 2), ("user.go", 6)]


def test_identity_read_from_an_unsigned_cookie():
    bad = [
        "def load(request):",
        "    cookie = request.cookies.get('session')",
        "    data = base64.b64decode(cookie)",
        "    session = json.loads(data)",
        "    return session",
    ]
    assert unsigned_cookie_sessions("s.py", bad, "python") == [(4, bad[3])]
    signed = bad[:3] + ["    session = json.loads(fernet.decrypt(data))", "    return session"]
    assert unsigned_cookie_sessions("s.py", signed, "python") == []
    cs = [
        'var raw = HttpContext.Request.Cookies["sso_ctx"];',
        "var bytes = Convert.FromBase64String(raw);",
        "var c = JObject.Parse(Encoding.UTF8.GetString(bytes));",
        'var userId = c["auth_user"];',
    ]
    assert "VX-UNSIGNED-COOKIE-SESSION" in _ids("\n".join(cs), "csharp")


def test_cors_any_origin_with_credentials_only_in_one_policy():
    bad = 'builder => builder.AllowAnyOrigin()\n    .AllowAnyMethod()\n    .AllowCredentials());'
    assert "VX-CORS-CREDENTIALS" in _ids(bad, "csharp")
    split = "if (open)\n{\n    b.AllowAnyOrigin();\n}\nelse\n{\n    b.WithOrigins(hosts).AllowCredentials();\n}"
    assert "VX-CORS-CREDENTIALS" not in _ids(split, "csharp")
    assert "VX-CORS-CREDENTIALS" in _ids("app.use(cors({\n  origin: true,\n  credentials: true,\n}))", "javascript")
    assert "VX-CORS-CREDENTIALS" not in _ids("const a = { origin: '*' }\nconst b = { credentials: true }", "javascript")


# ── Ignore rules and .NET dependencies ────────────────────────────────────

def test_config_env_directory_is_scanned_but_a_virtualenv_is_not(tmp_path: Path):
    (tmp_path / "config" / "env").mkdir(parents=True)
    (tmp_path / "env" / "bin").mkdir(parents=True)
    (tmp_path / "env" / "pyvenv.cfg").write_text("home = /usr/bin\n")
    rules = IgnoreRules.for_repo(tmp_path)
    assert not rules.matches("config/env/all.js")
    assert rules.matches("env/lib/site.py")


def test_dotnet_project_files_are_dependency_manifests(tmp_path: Path):
    proj = tmp_path / "api.csproj"
    proj.write_text(
        '<Project Sdk="Microsoft.NET.Sdk.Web"><ItemGroup>\n'
        '<PackageReference Include="Newtonsoft.Json" Version="11.0.2" />\n'
        '<PackageReference Include="Serilog"><Version>2.10.0</Version></PackageReference>\n'
        '<PackageReference Include="Floating" Version="1.*" />\n'
        '<PackageReference Include="Central" />\n'
        "</ItemGroup></Project>\n"
    )
    assert parse_manifest(proj) == (
        "NuGet", {"Newtonsoft.Json": "11.0.2", "Serilog": "2.10.0"}, {"Floating", "Central"},
    )
    props = tmp_path / "Directory.Packages.props"
    props.write_text('<Project><ItemGroup><PackageVersion Include="Central" Version="[3.1.0]" /></ItemGroup></Project>')
    assert parse_manifest(props) == ("NuGet", {"Central": "3.1.0"}, set())
    cfg = tmp_path / "packages.config"
    cfg.write_text('<packages><package id="jQuery" version="1.7.1" targetFramework="net45" /></packages>')
    assert parse_manifest(cfg) == ("NuGet", {"jQuery": "1.7.1"}, set())
