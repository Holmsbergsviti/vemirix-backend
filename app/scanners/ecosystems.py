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

from app.core.logging import get_logger
from app.scanners.npm_tree import LOCAL_SPEC, parse_pnpm_tree

logger = get_logger(__name__)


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


# Most .NET projects have no lockfile: versions live in the project file
# (`<PackageReference Include="Newtonsoft.Json" Version="11.0.2" />`), in
# Directory.Packages.props under central package management (`<PackageVersion
# Include=... Version=.../>`), or in an old packages.config.
DOTNET_PROJECT_SUFFIXES = (".csproj", ".fsproj", ".vbproj")
_NUGET_REF = re.compile(
    r"<(?:PackageReference|PackageVersion)\b(?P<attrs>[^>]*?)(?:/>|>(?P<body>.*?)</(?:PackageReference|PackageVersion)>)",
    re.S | re.I,
)
_NUGET_CONFIG = re.compile(r"<package\b(?P<attrs>[^>]*?)/?>", re.I)


def _xml_attr(attrs: str, name: str) -> str | None:
    m = re.search(rf"\b{name}\s*=\s*\"([^\"]*)\"", attrs, re.I)
    return m.group(1).strip() if m else None


def _nuget_version(version: str | None) -> str | None:
    """A single exact version; ranges (`[1.0,2.0)`), floats (`1.*`) and `$(Prop)` are not."""
    if not version:
        return None
    version = version.strip()
    if re.fullmatch(r"\[\s*([\w.\-+]+)\s*\]", version):
        version = version.strip("[] ")
    return version if re.fullmatch(r"\d+(?:\.\d+){0,3}(?:-[\w.\-]+)?", version) else None


def parse_dotnet_project(text: str) -> tuple[dict[str, str], set[str]]:
    pinned: dict[str, str] = {}
    loose: set[str] = set()
    for m in _NUGET_REF.finditer(text):
        attrs = m.group("attrs")
        name = _xml_attr(attrs, "Include") or _xml_attr(attrs, "Update")
        if not name:
            continue
        raw = _xml_attr(attrs, "Version") or _xml_attr(attrs, "VersionOverride")
        if raw is None and m.group("body"):
            body = re.search(r"<Version>\s*([^<]+?)\s*</Version>", m.group("body"), re.I)
            raw = body.group(1) if body else None
        version = _nuget_version(raw)
        if version:
            pinned[name] = version
        else:
            loose.add(name)
    return pinned, loose


def parse_packages_config(text: str) -> tuple[dict[str, str], set[str]]:
    pinned: dict[str, str] = {}
    loose: set[str] = set()
    for m in _NUGET_CONFIG.finditer(text):
        name, version = _xml_attr(m.group("attrs"), "id"), _nuget_version(_xml_attr(m.group("attrs"), "version"))
        if not name:
            continue
        if version:
            pinned[name] = version
        else:
            loose.add(name)
    return pinned, loose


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


# ── Gradle (Maven coordinates) ─────────────────────────────────────────────
#
# Gradle resolves from Maven repositories, so its packages are OSV "Maven"
# packages named `group:artifact`, the same as pom.xml's.

# Configurations that only compile or run tests, or only feed the compiler.
# Nothing in them ships with the application.
# Matched as camel-case words: `testRuntimeClasspath`, `debugUnitTestRuntimeClasspath`,
# `androidTestImplementation`; not `latestRuntime`.
_GRADLE_DEV_CONFIG = re.compile(r"^test|Test(?=[A-Z]|$)|^annotationProcessor|^kapt|^ksp")


def _gradle_is_dev(configurations: set[str]) -> bool:
    return bool(configurations) and all(_GRADLE_DEV_CONFIG.search(c) for c in configurations)


def parse_gradle_lockfile_configs(text: str) -> dict[str, tuple[str, set[str]]]:
    """
    `gradle.lockfile`, one resolved module per line:

        com.fasterxml.jackson.core:jackson-databind:2.13.0=compileClasspath,runtimeClasspath
        empty=annotationProcessor

    Returns {group:artifact: (version, configurations)}. When a module is
    locked at two versions (one per configuration), the shipped one is kept.
    """
    out: dict[str, tuple[str, set[str]]] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        coordinate, _, configs = line.partition("=")
        parts = coordinate.split(":")
        if len(parts) != 3 or not all(parts):
            continue  # `empty=...` and anything malformed
        name, version = f"{parts[0]}:{parts[1]}", parts[2]
        configurations = {c.strip() for c in configs.split(",") if c.strip()}
        if name in out:
            kept, seen = out[name]
            if _gradle_is_dev(seen) and not _gradle_is_dev(configurations):
                kept = version
            configurations |= seen
            version = kept
        out[name] = (version, configurations)
    return out


def parse_gradle_lockfile(text: str) -> dict[str, str]:
    return {name: version for name, (version, _) in parse_gradle_lockfile_configs(text).items()}


# `implementation("g:a:1.2")`, `api 'g:a:1.2'`, `testImplementation(group: "g", name: "a", version: "1.2")`.
_GRADLE_STRING_DEP = re.compile(
    r"""^\s*(?P<conf>[A-Za-z]\w*)\s*\(?\s*(?:platform\s*\(\s*|enforcedPlatform\s*\(\s*)?"""
    r"""(?P<q>["'])(?P<group>[\w.\-]+):(?P<artifact>[\w.\-]+)(?::(?P<version>[^"':@]+))?(?:[:@][^"']*)?(?P=q)""",
    re.MULTILINE,
)
_GRADLE_MAP_DEP = re.compile(
    r"""^\s*(?P<conf>[A-Za-z]\w*)\s*\(?\s*group\s*[:=]\s*["'](?P<group>[\w.\-]+)["']\s*,\s*"""
    r"""name\s*[:=]\s*["'](?P<artifact>[\w.\-]+)["']"""
    r"""(?:\s*,\s*version\s*[:=]\s*["'](?P<version>[^"']+)["'])?""",
    re.MULTILINE,
)
# `val ktorVersion = "2.3.0"`, `def springVersion = '5.3.20'`, `ext.kotlin_version = '1.9.0'`,
# `set("jacksonVersion", "2.15.0")` is left alone: too many shapes to guess.
_GRADLE_VARIABLE = re.compile(
    r"""^\s*(?:val|var|def|ext\.|extra\[")?\s*["']?(?P<name>\w+)["']?\]?\s*(?::\s*String\s*)?=\s*["'](?P<value>[\w.\-]+)["']""",
    re.MULTILINE,
)
_GRADLE_INTERPOLATION = re.compile(r"^\$\{?(\w+)\}?$")
_SPRING_BOOT_PLUGIN = re.compile(
    r"""id\s*\(?\s*["']org\.springframework\.boot["']\s*\)?\s*version\s*\(?\s*["']([\w.\-]+)["']"""
)
# Gradle configuration names are lower camel case; these are not dependencies.
_GRADLE_NOT_CONFIGS = {"id", "classpath", "plugin", "apply", "include", "mavenBom", "kotlin"}
_EXACT_VERSION = re.compile(r"^\d+(\.\d+)*([.\-+][\w.\-]+)?$")


def parse_build_gradle_scoped(text: str) -> tuple[dict[str, str], set[str], set[str], set[str]]:
    """
    `build.gradle` and `build.gradle.kts`: dependencies written as literals.

    Returns (pinned, unresolved, runtime names, dev-only names). A version from
    a variable defined in the same file is resolved; one from
    gradle.properties, a BOM, a version catalog or a dynamic range (`1.+`,
    `[1.0,2.0)`) is reported as unresolved rather than guessed. The Spring
    Boot plugin's version is the version of every Spring Boot artifact it
    manages, so versionless `org.springframework.boot:*` dependencies take it.
    """
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = "\n".join(line.split("//", 1)[0] for line in text.splitlines())
    variables = {m.group("name"): m.group("value") for m in _GRADLE_VARIABLE.finditer(text)}
    boot = _SPRING_BOOT_PLUGIN.search(text)
    boot_version = boot.group(1) if boot else None

    pinned: dict[str, str] = {}
    loose: set[str] = set()
    configs: dict[str, set[str]] = {}
    if boot_version:
        pinned["org.springframework.boot:spring-boot"] = boot_version

    for pattern in (_GRADLE_STRING_DEP, _GRADLE_MAP_DEP):
        for m in pattern.finditer(text):
            conf = m.group("conf")
            if conf in _GRADLE_NOT_CONFIGS:
                continue
            name = f"{m.group('group')}:{m.group('artifact')}"
            version = (m.group("version") or "").strip()
            interpolated = _GRADLE_INTERPOLATION.match(version)
            if interpolated:
                version = variables.get(interpolated.group(1), "")
            if not version and boot_version and name.startswith("org.springframework.boot:"):
                version = boot_version
            configs.setdefault(name, set()).add(conf)
            if version and _EXACT_VERSION.match(version):
                pinned[name] = version
            else:
                loose.add(name)

    loose -= set(pinned)
    dev = {n for n, c in configs.items() if _gradle_is_dev(c)}
    runtime = set(configs) - dev
    if boot_version:
        runtime.add("org.springframework.boot:spring-boot")
    return pinned, loose, runtime, dev


def parse_build_gradle(text: str) -> tuple[dict[str, str], set[str]]:
    pinned, loose, _, _ = parse_build_gradle_scoped(text)
    return pinned, loose


def gradle_scopes(path: Path) -> tuple[set[str], set[str]]:
    """(names something ships, names only tests or the compiler use) for a Gradle file."""
    name = path.name.lower()
    try:
        if name == "gradle.lockfile":
            locked = parse_gradle_lockfile_configs(_read(path))
            dev = {n for n, (_, c) in locked.items() if _gradle_is_dev(c)}
            return set(locked) - dev, dev
        if name in ("build.gradle", "build.gradle.kts"):
            _, _, runtime, dev = parse_build_gradle_scoped(_read(path))
            return runtime, dev
    except Exception as exc:
        # An unreadable or unparseable build file just has no known scopes;
        # log it so a parser gap shows up instead of vanishing.
        logger.debug("gradle_scope_unparsed", path=str(path), error=str(exc))
    return set(), set()


def parse_version_catalog(text: str) -> tuple[dict[str, str], set[str]]:
    """
    `gradle/libs.versions.toml`, the version catalog most new Gradle builds use:

        [versions]
        ktor = "2.3.0"
        [libraries]
        ktor-core = { module = "io.ktor:ktor-server-core", version.ref = "ktor" }
        okhttp = "com.squareup.okhttp3:okhttp:4.12.0"
    """
    try:
        data = tomllib.loads(text)
    except Exception:
        return {}, set()
    versions = data.get("versions", {}) or {}
    pinned: dict[str, str] = {}
    loose: set[str] = set()
    for spec in (data.get("libraries", {}) or {}).values():
        if isinstance(spec, str):
            parts = spec.split(":")
            name, version = (f"{parts[0]}:{parts[1]}", parts[2] if len(parts) > 2 else "") if len(parts) >= 2 else ("", "")
        elif isinstance(spec, dict):
            module = spec.get("module") or (
                f"{spec['group']}:{spec['name']}" if spec.get("group") and spec.get("name") else "")
            name = str(module)
            version = spec.get("version", "")
            if isinstance(version, dict):
                ref = version.get("ref")
                version = versions.get(ref, "") if ref else version.get("strictly") or version.get("require", "")
            if isinstance(version, dict):  # [versions] entry written as a rich version
                version = version.get("strictly") or version.get("require", "")
        else:
            continue
        if not name or name.count(":") != 1:
            continue
        version = str(version or "")
        if _EXACT_VERSION.match(version):
            pinned[name] = version
        else:
            loose.add(name)
    return pinned, loose


# ── Dart / Flutter (Pub) ─────────────────────────────────────────────────────

def parse_pubspec_lock(text: str) -> dict[str, str]:
    """
    `pubspec.lock`, the Dart/Flutter lockfile (YAML):

        packages:
          http:
            dependency: "direct main"
            source: hosted
            version: "1.2.0"

    Only `source: hosted` packages live on pub.dev, which is what OSV's `Pub`
    ecosystem covers. Git, path and SDK dependencies have no pub.dev version to
    look up, so they are left out rather than guessed at.
    """
    import yaml

    try:
        data = yaml.safe_load(text) or {}
    except Exception:
        return {}
    packages = (data.get("packages") or {}) if isinstance(data, dict) else {}
    out: dict[str, str] = {}
    for name, meta in packages.items():
        if not isinstance(meta, dict) or meta.get("source") != "hosted":
            continue
        # The published name is in `description.name` when present; the map key
        # can be an alias.
        desc = meta.get("description")
        pub_name = desc.get("name") if isinstance(desc, dict) and desc.get("name") else name
        version = str(meta.get("version") or "")
        if pub_name and version:
            out[str(pub_name)] = version
    return out


# ── Elixir / Erlang (Hex) ────────────────────────────────────────────────────

# `"name": {:hex, :package, "1.2.3", ...}` — only :hex entries are on hex.pm,
# which OSV's `Hex` ecosystem covers. :git / :path entries have no Hex version.
_MIX_HEX = re.compile(
    r'"[^"]+"\s*:\s*\{\s*:hex\s*,\s*:([A-Za-z0-9_]+)\s*,\s*"([^"]+)"'
)


def parse_mix_lock(text: str) -> dict[str, str]:
    """`mix.lock`, the Elixir lockfile (Elixir map literal of Hex releases)."""
    return {name: version for name, version in _MIX_HEX.findall(text)}


# ── Swift (SwiftPM) ──────────────────────────────────────────────────────────

def _swift_package_name(url: str) -> str:
    """
    OSV's `SwiftURL` ecosystem names a package by its source URL with the
    scheme and any `.git` suffix removed, e.g. `github.com/apple/swift-nio`.
    """
    url = url.strip()
    url = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", url)   # https://, http://, git://
    url = re.sub(r"^git@([^:]+):", r"\1/", url)             # git@github.com:owner/repo
    return url.removesuffix(".git").rstrip("/")


def parse_package_resolved(text: str) -> dict[str, str]:
    """
    `Package.resolved`, the SwiftPM lockfile (JSON). Both layouts:

    - v1 nests pins under `object.pins`, each with `repositoryURL` and
      `state.version`.
    - v2/v3 use a top-level `pins` list, each with `location` and
      `state.version`.

    A pin held to a branch or a bare revision has no `state.version`; it is
    left out rather than guessed at.
    """
    try:
        data = json.loads(text)
    except Exception:
        return {}
    if not isinstance(data, dict):
        return {}
    pins = data.get("pins")
    if pins is None:
        pins = (data.get("object") or {}).get("pins")
    out: dict[str, str] = {}
    for pin in pins or []:
        if not isinstance(pin, dict):
            continue
        url = pin.get("location") or pin.get("repositoryURL")
        version = (pin.get("state") or {}).get("version")
        if url and version:
            out[_swift_package_name(str(url))] = str(version)
    return out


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
    "gradle.lockfile": ("Maven", parse_gradle_lockfile),
    "pubspec.lock": ("Pub", parse_pubspec_lock),
    "mix.lock": ("Hex", parse_mix_lock),
    "package.resolved": ("SwiftURL", parse_package_resolved),
}

# filename -> (ecosystem, parser returning ({name: version}, {unresolved names}))
MANIFESTS: dict[str, tuple[str, Callable[[str], tuple[dict[str, str], set[str]]]]] = {
    "pyproject.toml": ("PyPI", parse_pyproject),
    "package.json": ("npm", parse_package_json),
    "pom.xml": ("Maven", parse_pom_xml),
    "build.gradle": ("Maven", parse_build_gradle),
    "build.gradle.kts": ("Maven", parse_build_gradle),
    "libs.versions.toml": ("Maven", parse_version_catalog),
    "directory.packages.props": ("NuGet", parse_dotnet_project),
    "packages.config": ("NuGet", parse_packages_config),
}


def is_manifest(name: str) -> bool:
    """`name` (lower case) is a manifest this module reads."""
    return (
        name in MANIFESTS
        or (name.startswith("requirements") and name.endswith(".txt"))
        or name.endswith(DOTNET_PROJECT_SUFFIXES)
    )

# requirements*.txt is matched by glob rather than exact name.
REQUIREMENTS_GLOB = "requirements*.txt"

ECOSYSTEM_LABELS = {
    "PyPI": "Python", "npm": "JavaScript / TypeScript", "Go": "Go",
    "RubyGems": "Ruby", "crates.io": "Rust", "Packagist": "PHP",
    "NuGet": ".NET", "Maven": "Java / Kotlin",
    "Pub": "Dart / Flutter", "Hex": "Elixir / Erlang", "SwiftURL": "Swift",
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
    if not entry and name.endswith(DOTNET_PROJECT_SUFFIXES):
        entry = ("NuGet", parse_dotnet_project)
    if not entry:
        return "", {}, set()
    ecosystem, parser = entry
    try:
        pinned, loose = parser(_read(path))
    except Exception:
        return ecosystem, {}, set()
    return ecosystem, {n: normalize_version(ecosystem, v) for n, v in pinned.items()}, loose
