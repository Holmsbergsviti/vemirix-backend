"""
Dependency manifests and lockfiles, by language ecosystem.

Purpose:
- Work out which package versions a repository actually installs, for any
  ecosystem OSV covers -- not only PyPI.

Two rules shape everything here.

**A lockfile beats a manifest.** A lockfile records what is installed; a
manifest records what is permitted. `express@^4.17.1` could be any of a hundred
releases, and only one of them is running.

**What cannot be resolved is reported, never guessed.** Picking the lowest
version in a range invents vulnerabilities; picking the highest hides them. The
scanner says which packages it could not pin, which is the only answer that is
true.
"""
from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

try:
    import tomllib
except ImportError:  # Python < 3.11
    import tomli as tomllib  # type: ignore

from app.scanners.npm_tree import LOCAL_SPEC, parse_pnpm_tree


@dataclass(frozen=True)
class Package:
    """One resolved dependency. `ecosystem` is the OSV ecosystem name."""

    ecosystem: str
    name: str
    version: str


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _toml_packages(text: str) -> dict[str, str]:
    """`[[package]] name/version` — the shape uv, poetry, pdm and Cargo share."""
    try:
        data = tomllib.loads(text)
    except Exception:
        return {}
    return {
        str(p["name"]).lower(): str(p["version"])
        for p in (data.get("package", []) or [])
        if p.get("name") and p.get("version")
    }


# ── PyPI ───────────────────────────────────────────────────────────────────

_PY_EXACT = re.compile(r"^([A-Za-z0-9_\-\.]+)\s*==\s*([^\s;,\[\]]+)")
_PY_ANY = re.compile(r"^([A-Za-z0-9_\-\.]+)\s*(\[[^\]]*\])?\s*([<>=!~].*)?$")


def parse_requirements_txt(text: str) -> tuple[dict[str, str], set[str]]:
    pinned: dict[str, str] = {}
    loose: set[str] = set()
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith(("-r", "-c", "--", "-e", ".", "/")):
            continue
        exact = _PY_EXACT.match(line)
        if exact:
            pinned[exact.group(1).lower()] = exact.group(2)
        elif _PY_ANY.match(line):
            loose.add(_PY_ANY.match(line).group(1).lower())  # type: ignore[union-attr]
    return pinned, loose


def parse_pyproject(text: str) -> tuple[dict[str, str], set[str]]:
    try:
        data = tomllib.loads(text)
    except Exception:
        return {}, set()

    specs: list[str] = list(data.get("project", {}).get("dependencies", []) or [])
    for group in (data.get("project", {}).get("optional-dependencies", {}) or {}).values():
        specs.extend(group or [])
    poetry = data.get("tool", {}).get("poetry", {})
    for key in ("dependencies", "dev-dependencies"):
        for name, spec in (poetry.get(key, {}) or {}).items():
            if name.lower() == "python":
                continue
            version = spec if isinstance(spec, str) else (spec or {}).get("version", "")
            specs.append(f"{name}{version}")

    pinned: dict[str, str] = {}
    loose: set[str] = set()
    for spec in specs:
        spec = str(spec).split(";", 1)[0].strip()
        exact = _PY_EXACT.match(spec)
        if exact:
            pinned[exact.group(1).lower()] = exact.group(2)
        elif _PY_ANY.match(spec):
            loose.add(_PY_ANY.match(spec).group(1).lower())  # type: ignore[union-attr]
    return pinned, loose


# ── npm ────────────────────────────────────────────────────────────────────

def parse_package_lock(text: str) -> dict[str, str]:
    """
    npm's lockfile, both layouts.

    v1 nests `dependencies`; v2/v3 use a flat `packages` map keyed by install
    path, where "" is the project itself and the rest look like
    "node_modules/express" or "node_modules/a/node_modules/b".
    """
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return {}

    out: dict[str, str] = {}

    for path, meta in (data.get("packages", {}) or {}).items():
        # "" is the project and "apps/api" a workspace: the repository's own
        # code, not something installed from the registry. Neither is a link.
        if "node_modules/" not in path or not isinstance(meta, dict) or meta.get("link"):
            continue
        name = meta.get("name") or path.split("node_modules/")[-1]
        version = meta.get("version")
        if name and version:
            out[str(name).lower()] = str(version)

    def walk(deps: dict) -> None:
        for name, meta in (deps or {}).items():
            if isinstance(meta, dict) and meta.get("version"):
                out.setdefault(str(name).lower(), str(meta["version"]))
                walk(meta.get("dependencies", {}))

    walk(data.get("dependencies", {}) or {})
    return out


_YARN_ENTRY = re.compile(r'^"?((?:@[^/\s"]+/)?[^@\s"]+)@[^\n]*?:\n(?:.*\n)*?\s+version:?\s+"?([^"\s]+)"?',
                         re.MULTILINE)


def parse_yarn_lock(text: str) -> dict[str, str]:
    """Yarn's own format (v1) and the YAML-ish berry format both expose `version`."""
    out: dict[str, str] = {}
    for match in _YARN_ENTRY.finditer(text):
        out[match.group(1).lower()] = match.group(2)
    return out


def parse_pnpm_lock(text: str) -> dict[str, str]:
    """
    pnpm's lockfile is YAML, keyed `/name/1.2.3` (v5), `/name@1.2.3` (v6) or
    `name@1.2.3` (v9). Scoped v9 keys are quoted (`'@fastify/jwt@8.0.1':`),
    which a line regex used to miss -- every scoped package then fell through to
    "not pinned, no lockfile", on a repository with its lockfile committed.
    """
    tree = parse_pnpm_tree(text)
    if tree is None:
        return {}
    out: dict[str, str] = {}
    for name, version in sorted(tree.packages):
        out.setdefault(name, version)
    return out


def parse_package_json(text: str) -> tuple[dict[str, str], set[str]]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return {}, set()
    pinned: dict[str, str] = {}
    loose: set[str] = set()
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, spec in (data.get(section, {}) or {}).items():
            spec = str(spec)
            if LOCAL_SPEC.match(spec):
                continue  # the repository's own workspace packages
            if re.fullmatch(r"\d+\.\d+\.\d+([-+][\w.]+)?", spec):
                pinned[name.lower()] = spec
            else:
                loose.add(name.lower())
    return pinned, loose


# ── Go ─────────────────────────────────────────────────────────────────────

_GO_REQUIRE_LINE = re.compile(r"^\s*([\w./~\-]+\.[\w./~\-]+)\s+(v[\w.\-+]+)")


def parse_go_mod(text: str) -> dict[str, str]:
    """
    go.mod pins exact versions, so it needs no lockfile to be authoritative.

    Lines look like `require github.com/gin-gonic/gin v1.9.1`, either singly or
    inside a `require (...)` block. `// indirect` comments are kept: a
    transitive dependency is still installed.
    """
    out: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line or line.startswith(("module ", "go ", "toolchain ")):
            continue
        line = re.sub(r"^require\s+", "", line)
        if line.startswith(("replace", "exclude", "retract", "(", ")")):
            continue
        m = _GO_REQUIRE_LINE.match(line)
        if m:
            out[m.group(1)] = m.group(2)
    return out


def parse_go_sum(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1].startswith("v"):
            out.setdefault(parts[0], parts[1].removesuffix("/go.mod"))
    return out


# ── RubyGems ───────────────────────────────────────────────────────────────

def parse_gemfile_lock(text: str) -> dict[str, str]:
    """The indented `specs:` block lists every resolved gem and its version."""
    out: dict[str, str] = {}
    in_specs = False
    for raw in text.splitlines():
        if raw.strip() == "specs:":
            in_specs = True
            continue
        if in_specs:
            if raw and not raw.startswith(" "):
                in_specs = False
                continue
            m = re.match(r"^\s{4}([A-Za-z0-9_\-\.]+) \(([^)]+)\)", raw)
            if m:
                out[m.group(1).lower()] = m.group(2)
    return out


# ── Packagist (PHP) ────────────────────────────────────────────────────────

def parse_composer_lock(text: str) -> dict[str, str]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return {}
    out: dict[str, str] = {}
    for section in ("packages", "packages-dev"):
        for pkg in (data.get(section, []) or []):
            if pkg.get("name") and pkg.get("version"):
                out[str(pkg["name"]).lower()] = str(pkg["version"]).lstrip("v")
    return out


# ── NuGet ──────────────────────────────────────────────────────────────────

def parse_nuget_lock(text: str) -> dict[str, str]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return {}
    out: dict[str, str] = {}
    for framework in (data.get("dependencies", {}) or {}).values():
        for name, meta in (framework or {}).items():
            version = (meta or {}).get("resolved") or (meta or {}).get("requested")
            if version and not str(version).startswith("["):
                out[str(name).lower()] = str(version)
    return out


# ── Maven ──────────────────────────────────────────────────────────────────

_POM_DEP = re.compile(
    r"<dependency>\s*(?:<!--.*?-->\s*)*"
    r".*?<groupId>\s*([^<\s]+)\s*</groupId>"
    r".*?<artifactId>\s*([^<\s]+)\s*</artifactId>"
    r".*?<version>\s*([^<\s]+)\s*</version>",
    re.S,
)


def parse_pom_xml(text: str) -> tuple[dict[str, str], set[str]]:
    """
    Literal `<version>` values only.

    Maven resolves versions through property interpolation, parent POMs and
    dependency management, none of which can be done without the Maven
    toolchain. A `${spring.version}` placeholder is therefore reported as
    unresolved rather than guessed at.
    """
    pinned: dict[str, str] = {}
    loose: set[str] = set()
    for group, artifact, version in _POM_DEP.findall(text):
        name = f"{group}:{artifact}"
        if version.startswith("${") or not re.match(r"^[\w.\-]+$", version):
            loose.add(name)
        else:
            pinned[name] = version
    return pinned, loose


# ── Registry ───────────────────────────────────────────────────────────────

# filename (lowercased) -> (OSV ecosystem, parser returning {name: version})
LOCKFILES: dict[str, tuple[str, Callable[[str], dict[str, str]]]] = {
    "uv.lock": ("PyPI", _toml_packages),
    "poetry.lock": ("PyPI", _toml_packages),
    "pdm.lock": ("PyPI", _toml_packages),
    "pipfile.lock": ("PyPI", lambda t: {
        p.lower(): str(m.get("version", "")).lstrip("=")
        for section in ("default", "develop")
        for p, m in ((json.loads(t) if t.strip().startswith("{") else {}).get(section, {}) or {}).items()
        if (m or {}).get("version")
    }),
    "package-lock.json": ("npm", parse_package_lock),
    "npm-shrinkwrap.json": ("npm", parse_package_lock),
    "yarn.lock": ("npm", parse_yarn_lock),
    "pnpm-lock.yaml": ("npm", parse_pnpm_lock),
    "go.sum": ("Go", parse_go_sum),
    "go.mod": ("Go", parse_go_mod),          # go.mod pins exactly; no lock needed
    "gemfile.lock": ("RubyGems", parse_gemfile_lock),
    "cargo.lock": ("crates.io", _toml_packages),
    "composer.lock": ("Packagist", parse_composer_lock),
    "packages.lock.json": ("NuGet", parse_nuget_lock),
}

# filename -> (ecosystem, parser returning ({name: version}, {unresolved names}))
MANIFESTS: dict[str, tuple[str, Callable[[str], tuple[dict[str, str], set[str]]]]] = {
    "pyproject.toml": ("PyPI", parse_pyproject),
    "package.json": ("npm", parse_package_json),
    "pom.xml": ("Maven", parse_pom_xml),
}

# requirements*.txt is matched by glob rather than exact name.
REQUIREMENTS_GLOB = "requirements*.txt"

ECOSYSTEM_LABELS = {
    "PyPI": "Python", "npm": "JavaScript / TypeScript", "Go": "Go",
    "RubyGems": "Ruby", "crates.io": "Rust", "Packagist": "PHP",
    "NuGet": ".NET", "Maven": "Java / Kotlin",
}


def normalize_version(ecosystem: str, version: str) -> str:
    """
    Put a version in the form OSV compares against.

    Go module versions are written `v1.9.1` in go.mod, but OSV records Go
    ranges unprefixed (`"fixed": "1.7.7"` — checked against GHSA-h395-qcrw-5vmq).
    Composer tags carry the same `v`. Querying with the prefix silently matches
    nothing, which in a vulnerability scanner reads as "you are fine".
    """
    version = version.strip()
    if ecosystem in ("Go", "Packagist") and version.startswith("v"):
        return version[1:]
    return version


def parse_lockfile(path: Path) -> tuple[str, dict[str, str]]:
    """Return (ecosystem, {name: version}) for a known lockfile, else ("", {})."""
    entry = LOCKFILES.get(path.name.lower())
    if not entry:
        return "", {}
    ecosystem, parser = entry
    try:
        found = parser(_read(path))
    except Exception:
        return ecosystem, {}
    return ecosystem, {n: normalize_version(ecosystem, v) for n, v in found.items()}


def parse_manifest(path: Path) -> tuple[str, dict[str, str], set[str]]:
    """Return (ecosystem, pinned, unresolved) for a known manifest."""
    name = path.name.lower()
    if name.startswith("requirements") and name.endswith(".txt"):
        pinned, loose = parse_requirements_txt(_read(path))
        return "PyPI", pinned, loose
    entry = MANIFESTS.get(name)
    if not entry:
        return "", {}, set()
    ecosystem, parser = entry
    try:
        pinned, loose = parser(_read(path))
    except Exception:
        return ecosystem, {}, set()
    return ecosystem, {n: normalize_version(ecosystem, v) for n, v in pinned.items()}, loose
