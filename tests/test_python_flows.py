"""
Python SSRF / path traversal / unverified-JWT checks, and the infra secret
rules added beside them (npm tokens, connection-URL passwords, framework
secret keys, unquoted config values).

Each positive has a look-alike that must stay quiet: these rules exist to add
recall without giving back precision.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from app.scanners.python.flows import scan_source
from app.scanners.python.secrets import SecretsScanner


def kinds(code: str) -> list[tuple[str, int]]:
    return [(h.kind, h.line) for h in scan_source(code)]


# ── SSRF ───────────────────────────────────────────────────────────────────


def test_flask_ssrf_direct_and_through_a_variable():
    code = (
        "import requests\n"
        "from flask import request\n"
        "def preview():\n"
        "    return requests.get(request.args['url'], timeout=5).text\n"
        "def preview2():\n"
        "    target = request.json.get('url')\n"
        "    return httpx.post(url=target).text\n"
    )
    assert kinds(code) == [("ssrf", 4), ("ssrf", 7)]


@pytest.mark.parametrize("call", [
    "requests.get(f'https://api.telegram.org/bot{TOKEN}/send?text={q}')",
    "requests.get(f'{settings.API_URL}/items/{q}')",
    "requests.get(BASE + '/items/' + q)",
    "requests.get('https://api.example.com/v1/{}'.format(q))",
])
def test_input_only_in_the_path_is_not_ssrf(call):
    code = f"from flask import request\ndef f():\n    q = request.args['q']\n    return {call}\n"
    assert kinds(code) == []


def test_base_url_without_slash_is_still_ssrf():
    code = "from flask import request\ndef f():\n    q = request.args['q']\n    return requests.get(BASE + q)\n"
    assert kinds(code) == [("ssrf", 4)]


def test_host_check_in_the_function_counts_as_handling_it():
    code = (
        "from urllib.parse import urlparse\n"
        "def f():\n"
        "    url = request.args['url']\n"
        "    if urlparse(url).hostname not in ALLOWED:\n"
        "        abort(400)\n"
        "    return requests.get(url)\n"
    )
    assert kinds(code) == []


def test_service_own_url_is_not_ssrf():
    code = "def sync(repo):\n    return requests.get(repo.webhook_url)\n"
    assert kinds(code) == []


# ── Path traversal ─────────────────────────────────────────────────────────


def test_send_file_with_joined_request_name_reported_once():
    code = (
        "import os\n"
        "def download():\n"
        "    return send_file(os.path.join(UPLOAD_DIR, request.args['name']))\n"
    )
    assert kinds(code) == [("path_traversal", 3)]


def test_fastapi_route_param_reaches_open():
    code = (
        "@router.get('/files/{name}')\n"
        "async def read(name: str, db: Session = Depends(get_db)):\n"
        "    with open(f'/srv/files/{name}') as f:\n"
        "        return f.read()\n"
    )
    assert kinds(code) == [("path_traversal", 3)]


@pytest.mark.parametrize("body", [
    "    name = os.path.basename(request.args['name'])\n    return open(os.path.join(D, name)).read()\n",
    "    name = secure_filename(request.args['name'])\n    return send_file(os.path.join(D, name))\n",
    "    p = validate_path_is_safe(request.args['name'])\n    return open(p).read()\n",
    "    p = (D / request.args['name']).resolve()\n    if not p.is_relative_to(D):\n        abort(404)\n    return open(p).read()\n",
    "    head, tail = os.path.split(request.args['name'])\n    return open(os.path.join(TMP, tail), 'wb')\n",
    "    return send_from_directory(D, request.args['name'])\n",
])
def test_cleaned_or_contained_paths_are_quiet(body):
    assert kinds(f"import os\ndef f():\n{body}") == []


def test_depends_params_and_non_routes_are_not_input():
    code = (
        "@router.get('/x')\n"
        "def x(current_user: CurrentUser, db=Depends(get_db)):\n"
        "    return open(current_user.avatar_path).read()\n"
        "def helper(name):\n"
        "    return open(name).read()\n"
    )
    assert kinds(code) == []


# ── JWT ────────────────────────────────────────────────────────────────────


def test_unverified_jwt_reported():
    code = (
        "import jwt\n"
        "def whoami():\n"
        "    claims = jwt.decode(\n"
        "        token,\n"
        "        options={'verify_signature': False},\n"
        "    )\n"
        "    return claims['sub']\n"
    )
    assert kinds(code) == [("jwt_unverified", 3)]


def test_peek_then_verify_is_fine():
    code = (
        "import jwt\n"
        "def issuer(token):\n"
        "    return jwt.decode(token, options={'verify_signature': False})['iss']\n"
        "def verify(token):\n"
        "    return jwt.decode(token, KEYS[issuer(token)], algorithms=['RS256'])\n"
    )
    assert kinds(code) == []


def test_verified_jwt_and_bytes_decode_are_fine():
    assert kinds("import jwt\ndef f(t):\n    return jwt.decode(t, KEY, algorithms=['HS256'])\n") == []
    assert kinds("def f(t):\n    return jwt.decode(t, verify=False)\n") == [("jwt_unverified", 2)]


# ── Helpers in the same file (toolshed report, Dec 2026) ───────────────────


def test_ssrf_through_a_helper_that_only_checks_the_scheme():
    code = (
        "import requests\n"
        "from urllib.parse import urlparse\n"
        "def fetch_image(url):\n"
        "    parsed = urlparse(url)\n"
        "    if parsed.scheme not in ('http', 'https') or not parsed.netloc:\n"
        "        raise ValueError('bad')\n"
        "    return requests.get(url, timeout=5).content\n"
        "@bp.route('/items/new', methods=('POST',))\n"
        "def create():\n"
        "    return fetch_image(request.form['image_url'].strip())\n"
    )
    assert kinds(code) == [("ssrf", 7)]


def test_helper_called_with_own_values_or_checking_the_host_is_quiet():
    helper = (
        "def fetch(url):\n"
        "    {check}\n"
        "    return requests.get(url).content\n"
        "@bp.route('/x', methods=('POST',))\n"
        "def create():\n"
        "    return fetch({arg})\n"
    )
    assert kinds(helper.format(check="pass", arg="settings.LOGO_URL")) == []
    assert kinds(helper.format(
        check="assert urlparse(url).hostname in ALLOWED_HOSTS", arg="request.form['u']",
    )) == []


def test_int_route_parameter_is_not_input():
    code = (
        "@bp.route('/items/<int:item_id>/image')\n"
        "def image(item_id):\n"
        "    item = get_item(item_id)\n"
        "    return send_file(upload_path('images', item['image_file']))\n"
        "@bp.route('/files/<name>')\n"
        "def raw(name):\n"
        "    return send_file(os.path.join(DIR, name))\n"
    )
    assert kinds(code) == [("path_traversal", 7)]


# ── SQL assembled in pieces ─────────────────────────────────────────────────


def test_sql_fragment_joined_into_query_reports_where_input_goes_in():
    code = (
        "def index():\n"
        "    q = request.args.get('q', '').strip()\n"
        "    clauses, params = [], []\n"
        "    if q:\n"
        "        clauses.append(f\"(name LIKE '%{q}%')\")\n"
        "    sql = 'SELECT * FROM items'\n"
        "    if clauses:\n"
        "        sql += ' WHERE ' + ' AND '.join(clauses)\n"
        "    return get_db().execute(sql, params).fetchall()\n"
    )
    assert kinds(code) == [("sql", 5)]


@pytest.mark.parametrize("line", [
    "db.execute('SELECT * FROM t WHERE name = ' + name)",
    "db.execute('SELECT * FROM t WHERE name = \\'%s\\'' % name)",
    "db.execute('SELECT * FROM t WHERE name = {}'.format(name))",
    "cur.executescript(f'DELETE FROM t WHERE name = {name}')",
])
def test_sql_built_from_input_in_one_call(line):
    code = f"def f():\n    name = request.args['n']\n    {line}\n"
    assert kinds(code) == [("sql", 3)]


@pytest.mark.parametrize("body", [
    # bound parameters
    "db.execute('SELECT * FROM t WHERE name LIKE ?', (f'%{q}%',))",
    # placeholders, one per value
    "marks = ','.join('?' for _ in q)\n    db.execute(f'SELECT * FROM t WHERE id IN ({marks})', q)",
    "db.execute(f\"SELECT * FROM t WHERE id IN ({','.join(['?'] * len(q))})\", q)",
    # an allow-listed column name
    "if q not in COLUMNS:\n        abort(400)\n    db.execute(f'SELECT * FROM t ORDER BY {q}')",
    # a number
    "db.execute(f'SELECT * FROM t LIMIT {int(q)}')",
    # SQLAlchemy expression: the ORM binds it
    "stmt = select(T).where(T.name == q)\n    session.execute(stmt)",
])
def test_parameterised_or_checked_sql_is_quiet(body):
    code = f"def f():\n    q = request.args['q']\n    {body}\n"
    assert kinds(code) == []


def test_sql_built_in_a_helper_from_route_input():
    code = (
        "def search(term):\n"
        "    return db.execute(f\"SELECT * FROM t WHERE name = '{term}'\").fetchall()\n"
        "@app.get('/s')\n"
        "def s():\n"
        "    return search(request.args['q'])\n"
    )
    assert kinds(code) == [("sql", 2)]


# ── IDOR ───────────────────────────────────────────────────────────────────

_BOOKINGS = (
    "@bp.route('/bookings')\n"                                              # 1
    "@login_required\n"
    "def mine():\n"
    "    return render_template('l.html', rows=db.execute('SELECT * FROM b WHERE renter_id = ?', (g.user['id'],)))\n"
    "@bp.route('/bookings/<int:booking_id>')\n"                             # 5
    "@login_required\n"
    "def detail(booking_id):\n"
    "    booking = db.execute('SELECT * FROM b WHERE id = ?', (booking_id,)).fetchone()\n"
    "    if booking is None:\n"
    "        abort(404)\n"                                                  # 10
    "    can_cancel = booking['renter_id'] == g.user['id']\n"
    "    return render_template('d.html', booking=booking, can_cancel=can_cancel)\n"
)


def test_record_by_url_id_without_owner_check():
    assert kinds(_BOOKINGS) == [("idor", 8)]


@pytest.mark.parametrize("fix", [
    "    if booking['renter_id'] != g.user['id']:\n        abort(404)\n",
    "    check_booking_access(booking)\n",
])
def test_owner_check_clears_idor(fix):
    code = _BOOKINGS.replace("    can_cancel", fix + "    can_cancel")
    assert kinds(code) == []


def test_idor_needs_login_and_a_sibling_that_checks():
    public = _BOOKINGS.replace("@login_required\ndef detail", "def detail")
    assert kinds(public) == []
    alone = _BOOKINGS.split("@bp.route('/bookings/<int")[0].replace("g.user['id']", "1")
    alone += "@bp.route('/b/<int:booking_id>')\n" + _BOOKINGS.split("'/bookings/<int:booking_id>')\n")[1]
    assert kinds(alone) == []
    admin = _BOOKINGS.replace("@login_required\ndef detail", "@admin_required\ndef detail")
    assert kinds(admin) == []


def test_fastapi_idor_and_scoped_lookup():
    code = (
        "@router.get('/docs')\n"
        "def docs(user: User = Depends(get_current_user)):\n"
        "    return db.query(Doc).filter_by(owner_id=user.id).all()\n"
        "@router.get('/docs/{doc_id}')\n"
        "def doc(doc_id: int, user: User = Depends(get_current_user)):\n"
        "    d = db.get(Doc, doc_id)\n"
        "    return d\n"
    )
    assert kinds(code) == [("idor", 6)]
    scoped = code.replace("d = db.get(Doc, doc_id)", "d = db.query(Doc).filter_by(id=doc_id, owner_id=user.id).first()")
    assert kinds(scoped) == []


def test_syntax_error_is_skipped():
    assert kinds("def f(:\n") == []


# ── Infra secrets ──────────────────────────────────────────────────────────


def _scan(tmp_path: Path, rel: str, text: str) -> list[str]:
    path = tmp_path / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return [f.title for f in SecretsScanner(tmp_path).scan() if f.file_path == rel]


def test_npm_token(tmp_path):
    titles = _scan(tmp_path, ".npmrc", "//registry.npmjs.org/:_authToken=npm_RjLvhQ8KNaXvPis7etSLMOFoycZT277pyX3L\n")
    assert "npm Access Token detected" in titles


@pytest.mark.parametrize("url,found", [
    ("postgresql://reporting:luF1hvGZyMIMp3SfprbOv48r@replica.acme.io:5432/billing", True),
    ("mongodb+srv://app:Q7mZ2xk9LpR4@cluster0.mongodb.net/db", True),
    ("postgresql://user:password@localhost/db", False),
    ("postgresql://user:${DB_PASSWORD}@db/app", False),
    ("postgresql://localhost/billing", False),
    ("https://user:Q7mZ2xk9LpR4@example.com/", False),
])
def test_connection_url_password(tmp_path, url, found):
    titles = _scan(tmp_path, "app/db.py", f'URL = "{url}"\n')
    assert ("Password in connection URL detected" in titles) is found


def test_framework_secret_key(tmp_path):
    titles = _scan(tmp_path, "config/settings.py",
                   'SECRET_KEY = "django-insecure--lJbd_w8Z946wYqqAGBa8HWYwMuiaVLsVT4qC4_r&4xjW8kaSg"\n')
    assert "Framework secret key detected" in titles
    assert _scan(tmp_path, "config/s2.py", "SECRET_KEY = os.environ['DJANGO_SECRET_KEY']\n") == []
    # The alphabet is typed to fill a slot, not a key.
    assert _scan(tmp_path, "config/s3.py",
                 "SECRET_KEY = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'\n") == []


@pytest.mark.parametrize("line,found", [
    ("      POSTGRES_PASSWORD: n8JzZjGueE3PWPHRtsYBAtewqcp2", True),
    ("      DB_PASSWORD: \"${DB_PASSWORD}\"", False),
    ("      DB_PASSWORD: ${DB_PASSWORD}", False),
    ("  password_min_length: 12", False),
    ("  secret_name: my-app-secrets-2", False),
    ("  password: 8文字以上で入力してください", False),
    ("  api_token: changeme", False),
])
def test_unquoted_yaml_values(tmp_path, line, found):
    titles = _scan(tmp_path, "docker-compose.yml", f"services:\n  db:\n    environment:\n{line}\n")
    assert ("Credential in configuration file detected" in titles) is found


def test_unquoted_rule_is_only_for_config_files(tmp_path):
    assert _scan(tmp_path, "app/x.py", "# POSTGRES_PASSWORD: n8JzZjGueE3PWPHRtsYBAtewqcp2\n") == []
    assert "Credential in configuration file detected" in _scan(
        tmp_path, ".env.production", "STRIPE_API_KEY=Zq8nK2mX7pL4vR9tW3yB6cF1\n",
    )


# ── Bandit post-processing ─────────────────────────────────────────────────


def _bandit_available() -> bool:
    import shutil
    return shutil.which("bandit") is not None


@pytest.mark.skipif(not _bandit_available(), reason="bandit not on PATH")
def test_md5_password_is_reported_as_weak_password_hashing(tmp_path):
    from app.scanners.python.sast import SASTScanner

    (tmp_path / "auth.py").write_text(
        "import hashlib\n"
        "def hash_password(password):\n"
        "    return hashlib.md5(password.encode()).hexdigest()\n"
        "def cache_key(body):\n"
        "    return hashlib.md5(body).hexdigest()\n"
    )
    found = {f.line_start: f for f in SASTScanner(tmp_path).scan() if f.extra.get("test_id") == "B324"}
    assert found[3].title.startswith("Weak password hashing")
    assert found[3].remediation.startswith("CWE-916")
    assert not found[5].title.startswith("Weak password hashing")


@pytest.mark.skipif(not _bandit_available(), reason="bandit not on PATH")
def test_sql_already_reported_by_b608_is_not_repeated(tmp_path):
    from app.scanners.python.sast import SASTScanner

    (tmp_path / "views.py").write_text(
        "def f():\n"
        "    name = request.args['n']\n"
        "    return db.execute(f\"SELECT * FROM users WHERE name = '{name}'\")\n"
    )
    ids = [f.extra.get("test_id") for f in SASTScanner(tmp_path).scan()]
    assert ids.count("B608") == 1 and "VX-PY-SQL" not in ids


# ── Stockroom report (Dec 2026): secrets in logs, uploads keeping their extension ──

@pytest.mark.parametrize(("line", "found"), [
    ('logger.warning("generated admin password: %s", password)', True),
    ('log.info(f"connecting with api_key={api_key}")', True),
    ('logger.info("user %s changed password", user.username)', False),
    ('logger.info("password is %d characters", len(password))', False),
    ('logger.warning(f"set {ADMIN_PASSWORD} to rotate it")', False),
    ('print("password", password)', False),
])
def test_secret_written_to_log(line, found):
    code = f"def boot(password, api_key):\n    {line}\n"
    assert (("log_secret", 2) in kinds(code)) is found


def test_flask_upload_keeps_client_extension():
    route = (
        "from flask import request\n"
        "from werkzeug.utils import secure_filename\n"
        "@app.post('/upload')\n"
        "def upload():\n"
        "    f = request.files['file']\n"
        "    f.save(os.path.join(UPLOADS, secure_filename(f.filename)))\n"
        "    return 'ok'\n"
    )
    assert ("upload", 6) in kinds(route)
    guarded = route.replace(
        "    f.save(", "    if not allowed_file(f.filename):\n        abort(400)\n    f.save("
    )
    assert not [k for k in kinds(guarded) if k[0] == "upload"]


@pytest.mark.parametrize(("url", "found"), [
    ("HOSTS[request.args['h']]", False),
    ("config.HOSTS.get(request.args['h'])", False),
    ("HOSTS.get('x', request.args['h'])", True),
    ("hosts[0] + request.args['h']", True),
    ("request.args['HOST']", True),
])
def test_a_lookup_in_a_constant_table_is_an_allowlist(url, found):
    code = (
        "from flask import request\nimport requests\n"
        f"@app.get('/f')\ndef f():\n    return requests.get({url}, timeout=5).text\n"
    )
    assert bool([k for k in kinds(code) if k[0] == "ssrf"]) is found
