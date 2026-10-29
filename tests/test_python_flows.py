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
