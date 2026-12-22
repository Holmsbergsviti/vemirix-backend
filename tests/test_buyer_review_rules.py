"""
Rules added after a blind test on deliberately vulnerable apps that are not in
the eval corpus (Vulnerable-Flask-App, VAmPI, DVWA, dvws-node, Dec 2026):
template injection, guessable signing keys, unverified JWT decodes inside a
function that claims to verify, Flask secret keys with a space, and shell
commands built only from values a shape check has already cleared.

Each positive has a look-alike that must stay quiet.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from app.scanners.base import IgnoreRules
from app.scanners.polyglot import PolyglotSASTScanner
from app.scanners.python.flows import scan_source
from app.scanners.python.secrets import SecretsScanner


def kinds(code: str) -> list[tuple[str, int]]:
    return [(h.kind, h.line) for h in scan_source(code)]


def poly(code: str, language: str, path: str = "src/app.x") -> list[tuple[str, str]]:
    scanner = PolyglotSASTScanner(Path("."), ignore=IgnoreRules())
    return [(f.extra["test_id"], f.severity) for f in scanner.scan_text(code, language, path)]


# ── Python template injection ─────────────────────────────────────────────────

def test_request_input_formatted_into_template_source():
    code = (
        "from flask import request, render_template_string\n"
        "def not_found(e):\n"
        "    page = '<h3>%s</h3>' % request.url\n"
        "    return render_template_string(page), 404\n"
    )
    assert kinds(code) == [("ssti", 4)]


def test_runtime_value_formatted_into_template_source():
    code = (
        "from flask import render_template_string\n"
        "def search():\n"
        "    try:\n"
        "        run()\n"
        "    except Exception as e:\n"
        "        page = f'<h1>Error</h1><p>{e}</p>'\n"
        "        return render_template_string(page)\n"
    )
    assert kinds(code) == [("ssti_built", 7)]


@pytest.mark.parametrize("code", [
    # Values passed as variables: the fix.
    "from flask import request, render_template_string\n"
    "def hi():\n"
    "    return render_template_string('<p>{{ n }}</p>', n=request.args['n'])\n",
    "from flask import render_template_string\n"
    "PAGE = '<p>{{ n }}</p>'\n"
    "def hi(n):\n"
    "    return render_template_string(PAGE, n=n)\n",
    # string.Template only substitutes; it cannot run code.
    "from string import Template\n"
    "from flask import request\n"
    "def hi():\n"
    "    return Template('Hi ' + request.args['n']).substitute()\n",
])
def test_template_lookalikes_stay_quiet(code):
    assert [k for k, _ in kinds(code) if k.startswith("ssti")] == []


def test_jinja_template_from_request():
    code = (
        "from jinja2 import Template\n"
        "from flask import request\n"
        "def hi():\n"
        "    return Template('Hi ' + request.args['n']).render()\n"
    )
    assert kinds(code) == [("ssti", 4)]


# ── Guessable signing keys ────────────────────────────────────────────────────

@pytest.mark.parametrize("line", [
    "app.config['SECRET_KEY'] = 'random'",
    "app.secret_key = 'secret'",
    "SECRET_KEY = 'dev'",
    "app.config.update(SECRET_KEY='changeme')",
    "app.config['JWT_SECRET_KEY'] = 'jwt'",
])
def test_short_signing_key_is_reported(line):
    assert [k for k, _ in kinds(line + "\n")] == ["weak_key"]


@pytest.mark.parametrize("code", [
    "import os\nSECRET_KEY = os.environ['SECRET_KEY']\n",
    "SECRET_KEY = ''\n",
    "PUBLIC_KEY = 'abc'\n",
    # Flask's tutorial: a throwaway default the instance config overrides.
    "def create_app():\n"
    "    app.config.from_mapping(SECRET_KEY='dev')\n"
    "    app.config.from_pyfile('config.py', silent=True)\n",
])
def test_key_lookalikes_stay_quiet(code):
    assert [k for k, _ in kinds(code) if k == "weak_key"] == []


def test_flask_secret_key_with_a_space_is_found(tmp_path):
    (tmp_path / "app.py").write_text("app.secret_key = 'F12Zr47j\\\\3yX R~X@H!jmM]Lwf/,?KT'\n")
    titles = [f.title for f in SecretsScanner(tmp_path).scan()]
    assert titles == ["Framework secret key detected"]


def test_key_generating_template_is_not_a_key(tmp_path):
    (tmp_path / "devise.rb").write_text("config.secret_key = '<%= SecureRandom.hex(64) %>'\n")
    assert SecretsScanner(tmp_path).scan() == []


# ── JWT decoded without verification ─────────────────────────────────────────

def test_unverified_decode_in_a_verify_function_is_reported_beside_a_real_one():
    code = (
        "import jwt\n"
        "def verify_jwt(token):\n"
        "    return jwt.decode(token, KEY, algorithms=['HS256'])\n"
        "def insecure_verify(token):\n"
        "    decoded = jwt.decode(token, verify=False)\n"
        "    return True\n"
    )
    assert kinds(code) == [("jwt_unverified", 5)]


def test_peek_before_a_real_verification_stays_quiet():
    code = (
        "import jwt\n"
        "def is_our_token(token):\n"
        "    payload = jwt.decode(token, options={'verify_signature': False})\n"
        "    return payload.get('owner') == 'us'\n"
        "def decode_access(token):\n"
        "    return jwt.decode(token, KEY, algorithms=['HS256'])\n"
    )
    assert kinds(code) == []


# ── Polyglot: template injection and weak secrets ─────────────────────────────

def test_ejs_template_built_from_input_but_not_data_passed_in():
    code = (
        "app.get('/hi', (req, res) => {\n"
        "  res.send(ejs.render('<h1>' + req.query.name + '</h1>'));\n"
        "});\n"
        "app.get('/ok', (req, res) => { res.send(ejs.render(PAGE, { name: req.query.name })); });\n"
    )
    assert ("VX-SSTI", "critical") in poly(code, "javascript", "src/app.js")
    assert len([r for r, _ in poly(code, "javascript", "src/app.js") if r == "VX-SSTI"]) == 1


def test_spel_and_twig_from_input():
    java = (
        "class C {\n"
        "  Object run(HttpServletRequest request) {\n"
        "    String expr = request.getParameter(\"q\");\n"
        "    return parser.parseExpression(expr).getValue();\n"
        "  }\n"
        "  Object ok() { return parser.parseExpression(\"1+1\").getValue(); }\n"
        "}\n"
    )
    assert [r for r, _ in poly(java, "java", "src/C.java")] == ["VX-SSTI"]
    php = "<?php\n$tpl = $twig->createTemplate(\"Hello \" . $_GET['n']);\n"
    assert [r for r, _ in poly(php, "php", "src/t.php")] == ["VX-SSTI"]


@pytest.mark.parametrize("line,hit", [
    ("app.use(session({ secret: 'keyboard cat', resave: false }));", True),
    ("const t = jwt.sign({ id: 1 }, 'secret');", True),
    ("app.use(cookieParser('kekse'));", True),
    ("const t = jwt.sign({ id: 1 }, process.env.JWT_SECRET);", False),
    ("app.use(session({ secret: process.env.SESSION_SECRET }));", False),
])
def test_js_weak_secret(line, hit):
    found = [r for r, _ in poly(line + "\n", "javascript", "src/app.js")]
    assert ("VX-JS-WEAK-SECRET" in found) is hit


# ── Shape checks clear a value ────────────────────────────────────────────────

def test_php_command_from_checked_octets_is_not_reported():
    code = (
        "<?php\n"
        "$target = $_REQUEST['ip'];\n"
        "$octet = explode('.', $target);\n"
        "if (is_numeric($octet[0]) && is_numeric($octet[1]) && is_numeric($octet[2]) && is_numeric($octet[3])) {\n"
        "  $target = $octet[0] . '.' . $octet[1] . '.' . $octet[2] . '.' . $octet[3];\n"
        "  $cmd = shell_exec('ping -c 4 ' . $target);\n"
        "}\n"
    )
    assert poly(code, "php", "src/ping.php") == []


def test_php_command_from_unchecked_input_still_critical():
    code = "<?php\n$target = $_REQUEST['ip'];\n$cmd = shell_exec('ping -c 4 ' . $target);\n"
    assert poly(code, "php", "src/ping.php") == [("VX-PHP-CMD", "critical")]


def test_js_anchored_regex_check_clears_input():
    code = (
        "const id = req.query.id;\n"
        "if (!/^\\d+$/.test(id)) return res.status(400).end();\n"
        "exec(`ls /data/${id}`);\n"
    )
    assert poly(code, "javascript", "src/a.js") == []


# ── Dependency check that could not run ───────────────────────────────────────

def test_osv_outage_is_reported_not_silent(tmp_path, monkeypatch):
    import json

    from app.scanners.python import deps as deps_module
    from app.scanners.python.deps import DepsScanner

    (tmp_path / "requirements.txt").write_text("requests==2.0.0\n")
    monkeypatch.setattr(deps_module, "_query_osv", lambda p, v, e="PyPI": None)
    findings = DepsScanner(tmp_path).scan()
    assert [f.title for f in findings] == ["Dependency check incomplete: 1 packages could not be checked"]
    assert findings[0].severity == "info"
    assert json.dumps(findings[0].evidence).count("requests@2.0.0") == 1


# ── Tools that read repositories get none of the worker's secrets ────────────

def test_tool_env_drops_service_secrets(monkeypatch):
    from app.scanners.base import tool_env
    from app.workers.tasks import _git_env

    monkeypatch.setenv("DATABASE_URL", "postgres://u:p@db/x")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-x")
    monkeypatch.setenv("PATH", "/usr/bin")
    env = tool_env()
    assert "DATABASE_URL" not in env and "ANTHROPIC_API_KEY" not in env
    assert env["PATH"] == "/usr/bin"
    git = _git_env("ghu_token")
    assert "DATABASE_URL" not in git and git["GIT_TERMINAL_PROMPT"] == "0"
    assert git["GIT_CONFIG_KEY_0"] == "http.https://github.com/.extraheader"
