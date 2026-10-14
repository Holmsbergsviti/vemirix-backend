"""
The Botsmith regression: a pnpm monorepo scanned as 100/Critical.

Botsmith (a Fastify 4 API, a Vite dashboard, vitest at the root, pnpm-lock.yaml
committed) came out of its first scan with 95 findings, 93 of them dependency
advisories. Its owner checked each one. These tests pin what was wrong:

- "no lockfile" for every scoped package, because v9 quotes scoped keys;
- workspace packages (`@hob/db`) treated as registry packages;
- vitest, vite, tar counted as if they shipped;
- axios's Node-only advisories counted for a browser-only bundle;
- every advisory a finding of its own, so one package counted twenty times;
- Fastify 4 being past end of life, the one real item, never said.

The lockfile below is a trimmed pnpm v9 lockfile of the same shape.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.ai.risk_score import compute_risk_score
from app.scanners.ecosystems import parse_lockfile
from app.scanners.normalize import normalize
from app.scanners.npm_tree import parse_pnpm_tree
from app.scanners.python import deps as deps_module
from app.scanners.python.deps import DepsScanner

PNPM_LOCK = """\
lockfileVersion: '9.0'

settings:
  autoInstallPeers: true

importers:

  .:
    devDependencies:
      vitest:
        specifier: ^2.1.0
        version: 2.1.9(@types/node@20.11.0)

  apps/api:
    dependencies:
      '@fastify/jwt':
        specifier: ^8.0.0
        version: 8.0.1
      '@hob/db':
        specifier: workspace:*
        version: link:../../packages/db
      bcrypt:
        specifier: ^5.1.0
        version: 5.1.1
      fastify:
        specifier: ^4.26.0
        version: 4.29.1

  apps/web:
    dependencies:
      axios:
        specifier: ^1.6.0
        version: 1.16.1
      react:
        specifier: ^18.2.0
        version: 18.3.1
    devDependencies:
      vite:
        specifier: ^5.0.0
        version: 5.4.21(@types/node@20.11.0)

  packages/db:
    dependencies:
      '@prisma/client':
        specifier: ^5.10.0
        version: 5.22.0

packages:

  '@fastify/jwt@8.0.1':
    resolution: {integrity: sha512-a}

  '@mapbox/node-pre-gyp@1.0.11':
    resolution: {integrity: sha512-b}

  '@prisma/client@5.22.0':
    resolution: {integrity: sha512-c}

  axios@1.16.1:
    resolution: {integrity: sha512-d}

  bcrypt@5.1.1:
    resolution: {integrity: sha512-e}

  fast-jwt@4.0.5:
    resolution: {integrity: sha512-f}

  fastify@4.29.1:
    resolution: {integrity: sha512-g}

  find-my-way@8.2.2:
    resolution: {integrity: sha512-h}

  react@18.3.1:
    resolution: {integrity: sha512-i}

  tar@6.2.1:
    resolution: {integrity: sha512-j}

  tinypool@1.1.1:
    resolution: {integrity: sha512-k}

  vite@5.4.21:
    resolution: {integrity: sha512-l}

  vitest@2.1.9:
    resolution: {integrity: sha512-m}

snapshots:

  '@fastify/jwt@8.0.1':
    dependencies:
      fast-jwt: 4.0.5

  '@mapbox/node-pre-gyp@1.0.11':
    dependencies:
      tar: 6.2.1

  '@prisma/client@5.22.0': {}

  axios@1.16.1: {}

  bcrypt@5.1.1:
    dependencies:
      '@mapbox/node-pre-gyp': 1.0.11

  fast-jwt@4.0.5: {}

  fastify@4.29.1:
    dependencies:
      find-my-way: 8.2.2

  find-my-way@8.2.2: {}

  react@18.3.1: {}

  tar@6.2.1: {}

  tinypool@1.1.1: {}

  vite@5.4.21(@types/node@20.11.0): {}

  vitest@2.1.9(@types/node@20.11.0):
    dependencies:
      tinypool: 1.1.1
      vite: 5.4.21(@types/node@20.11.0)
"""

CRITICAL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"   # 9.1
HIGH = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"       # 7.5


def _vuln(vid: str, summary: str, vector: str, fixed: str, details: str = "") -> dict:
    return {
        "id": vid, "summary": summary, "details": details, "aliases": [],
        "severity": [{"type": "CVSS_V3", "score": vector}],
        "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": fixed}]}]}],
    }


ADVISORIES = {
    "fastify": [
        _vuln("GHSA-fa01", "fastify validation bypass", HIGH, "5.3.0"),
        _vuln("GHSA-fa02", "fastify header bypass", HIGH, "5.4.0"),
    ],
    "fast-jwt": [
        _vuln("GHSA-gmvf-9v4p-v8jc", "fast-jwt: JWT auth bypass due to empty HMAC secret", CRITICAL, "6.2.4",
              "### Preconditions For this issue to occur the following MUST ALL be true: 1. async key"),
        _vuln("GHSA-jw02", "fast-jwt: claim bypass", HIGH, "5.0.6"),
    ],
    "find-my-way": [_vuln("GHSA-c96f", "find-my-way: DDoS with HTTP2", HIGH, "8.2.3")],
    "axios": [
        _vuln("GHSA-ax01", "Axios: HTTP/2 adapter bypasses configured DNS lookup and proxy controls", HIGH, "1.18.0",
              "Axios for Node.js does not apply configured DNS lookup or proxy controls"),
        _vuln("GHSA-ax02", "Axios: NO_PROXY bypass for 0.0.0.0", HIGH, "1.17.0"),
        _vuln("GHSA-ax03", "Axios: Prototype Pollution Gadget in toFormData options", HIGH, "1.17.2"),
    ],
    "vitest": [_vuln("GHSA-5xrq", "Vitest UI server arbitrary file read", CRITICAL, "2.1.10")],
    "tinypool": [_vuln("GHSA-5gmw", "Tinypool prototype pollution to RCE", CRITICAL, "1.1.2")],
    "vite": [_vuln("GHSA-fx2h", "vite server.fs.deny bypass", HIGH, "5.4.22")],
    "tar": [_vuln(f"GHSA-t{i:02d}", f"node-tar issue {i}", HIGH, "7.5.3") for i in range(9)],
}


@pytest.fixture
def botsmith(tmp_path: Path, monkeypatch) -> Path:
    (tmp_path / "pnpm-lock.yaml").write_text(PNPM_LOCK)
    (tmp_path / "package.json").write_text(json.dumps({"devDependencies": {"vitest": "^2.1.0"}}))
    for rel, manifest in {
        "apps/api": {"dependencies": {"fastify": "^4.26.0", "@fastify/jwt": "^8.0.0",
                                      "@hob/db": "workspace:*", "bcrypt": "^5.1.0"}},
        "apps/web": {"dependencies": {"axios": "^1.6.0", "react": "^18.2.0"},
                     "devDependencies": {"vite": "^5.0.0"}},
        "packages/db": {"dependencies": {"@prisma/client": "^5.10.0"}},
    }.items():
        (tmp_path / rel).mkdir(parents=True)
        (tmp_path / rel / "package.json").write_text(json.dumps(manifest))
    monkeypatch.setattr(deps_module, "_query_osv",
                        lambda name, version, ecosystem="PyPI": ADVISORIES.get(name, []))
    return tmp_path


def _by_title(findings, needle):
    hits = [f for f in findings if needle in f.title]
    assert len(hits) == 1, [f.title for f in findings]
    return hits[0]


def test_pnpm_v9_scoped_packages_are_read(tmp_path: Path):
    """Scoped v9 keys are quoted; a line regex used to skip every one of them."""
    path = tmp_path / "pnpm-lock.yaml"
    path.write_text(PNPM_LOCK)
    _, packages = parse_lockfile(path)
    assert packages["@fastify/jwt"] == "8.0.1"
    assert packages["@prisma/client"] == "5.22.0"
    assert packages["vitest"] == "2.1.9"
    assert "@hob/db" not in packages


def test_pnpm_tree_splits_runtime_from_dev():
    tree = parse_pnpm_tree(PNPM_LOCK)
    assert tree.importers["apps/api"].runtime == {"@fastify/jwt", "bcrypt", "fastify"}
    assert tree.importers["."].dev == {"vitest"}
    assert tree.edges["vitest"] == {"tinypool", "vite"}


def test_older_pnpm_key_shapes():
    v6 = "lockfileVersion: '6.0'\npackages:\n  /@scope/pkg@1.2.3(react@18.0.0):\n    dev: false\n"
    v5 = "lockfileVersion: 5.4\npackages:\n  /@scope/pkg/1.2.3_react@18.0.0:\n    dev: false\n"
    for text in (v6, v5):
        assert ("@scope/pkg", "1.2.3") in parse_pnpm_tree(text).packages


def test_a_committed_pnpm_lockfile_is_not_reported_missing(botsmith: Path):
    findings = DepsScanner(botsmith).scan()
    assert not any("not pinned" in f.title for f in findings)


def test_one_finding_per_package_not_per_advisory(botsmith: Path):
    findings = DepsScanner(botsmith).scan()
    tar = _by_title(findings, "tar@6.2.1")
    assert "9 known vulnerabilities" in tar.title
    assert len(tar.extra["vuln_ids"]) == 9
    assert "7.5.3" in tar.remediation


def test_dev_and_install_tooling_is_downweighted_not_hidden(botsmith: Path):
    findings = DepsScanner(botsmith).scan()
    vitest = _by_title(findings, "vitest@2.1.9")
    assert vitest.severity == "medium"          # critical, two steps down
    assert vitest.extra["scope"] == "dev" and vitest.extra["confidence"] == "low"
    assert _by_title(findings, "tinypool@").extra["scope"] == "dev"
    assert _by_title(findings, "vite@").severity == "low"
    # tar arrives through bcrypt -> node-pre-gyp, which only runs at install.
    tar = _by_title(findings, "tar@")
    assert tar.extra["scope"] == "dev" and tar.severity == "low"


def test_node_only_advisories_do_not_count_for_a_browser_bundle(botsmith: Path):
    findings = DepsScanner(botsmith).scan()
    axios = _by_title(findings, "axios@1.16.1")
    assert axios.extra["browser_only"] is True
    assert axios.severity == "medium"           # the gadget, one step down; the Node-only two go to low
    assert "only used in a browser bundle" in axios.description
    assert "1.18.0" in axios.remediation        # the upgrade still clears everything


def test_end_of_life_framework_is_the_top_item_and_absorbs_its_tree(botsmith: Path):
    findings = DepsScanner(botsmith).scan()
    eol = _by_title(findings, "Fastify 4 is past end of life")
    assert eol.severity == "high"
    assert set(eol.extra["folded_packages"]) == {"fastify@4.29.1", "fast-jwt@4.0.5", "find-my-way@8.2.2"}
    assert "Fastify 5" in eol.remediation
    for gone in ("fastify@4.29.1 —", "fast-jwt@", "find-my-way@"):
        assert not any(f.title.startswith(gone) for f in findings)


def test_conditional_advisory_is_one_step_down():
    from app.scanners.dep_judgement import judge_advisory

    text = ADVISORIES["fast-jwt"][0]["details"]
    judged = judge_advisory("critical", text, browser_only=False)
    assert (judged.severity, judged.confidence) == ("high", "medium")


def test_botsmith_no_longer_scores_critical(botsmith: Path):
    """95 findings and 100/Critical before; the same tree is now a handful and not Critical."""
    findings = DepsScanner(botsmith).scan()
    breakdown = compute_risk_score(normalize(findings))
    assert len(findings) <= 6
    assert breakdown.critical_count == 0
    assert breakdown.label != "Critical"
    assert breakdown.top_contributors[0].startswith("Fastify 4 is past end of life")


def test_a_lockfile_in_a_subdirectory_keys_workspaces_from_the_repo_root(tmp_path: Path, monkeypatch):
    (tmp_path / "web").mkdir()
    (tmp_path / "web" / "pnpm-lock.yaml").write_text(PNPM_LOCK)
    scanner = DepsScanner(tmp_path)
    scanner._collect()
    assert "web/apps/api" in scanner.npm_tree.importers
    assert "web" in scanner.npm_tree.importers


def test_shared_tooling_workspace_does_not_ship():
    """`tooling/eslint` lists eslint as a dependency; apps only devDepend on it."""
    from app.scanners.dep_context import build_npm_context

    lock = """\
lockfileVersion: '9.0'
importers:
  .:
    devDependencies:
      turbo: {specifier: ^2, version: 2.0.0}
  apps/web:
    dependencies:
      next: {specifier: ^14, version: 14.2.0}
    devDependencies:
      '@acme/eslint-config': {specifier: workspace:*, version: link:../../tooling/eslint}
  tooling/eslint:
    dependencies:
      eslint: {specifier: ^9, version: 9.0.0}
packages:
  next@14.2.0: {}
  eslint@9.0.0: {}
  turbo@2.0.0: {}
"""
    ctx = build_npm_context(Path("."), parse_pnpm_tree(lock), {})
    assert ctx.place("next").scope == "runtime"
    assert ctx.place("eslint").scope == "dev"
    assert ctx.place("turbo").scope == "dev"
