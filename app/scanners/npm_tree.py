"""
The shape of a JavaScript dependency tree: who installs what, and why.

A flat `{name: version}` list answers "is a vulnerable version installed?". It
cannot answer the question that decides whether anyone should care: **does it
ship?** Botsmith's first report counted vitest, tar and postcss -- build and
test tooling that never reaches a user -- exactly like the web framework that
serves every request, and rated the repository 100/Critical on the strength of
it.

pnpm's lockfile and npm's package-lock (v2+) record enough to answer that:

- **importers** -- each workspace package (`.`, `apps/api`, `apps/web`) and
  the direct dependencies it declares, split into runtime and dev;
- **edges** -- which packages each package pulls in.

From those, a package is *runtime* when some importer's runtime dependency
reaches it, and *dev* when only devDependencies do. Edges are keyed by name,
not name@version: when two versions of a package are installed their children
are merged, which can only make more things look runtime, never fewer. That
is the safe direction to be wrong in.

Yarn's lockfile records edges but not which importer is dev, so it is left to
the manifest-only fallback in `dep_context.py`.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

import yaml

# Specs that point at something other than a registry release. A workspace
# package (`workspace:*`, `link:../db`) is the repository's own code, not a
# third-party dependency, and has no advisories to look up.
LOCAL_SPEC = re.compile(r"^(?:workspace|link|file|portal|git\+?\w*|github|https?):")


@dataclass
class Importer:
    runtime: set[str] = field(default_factory=set)
    dev: set[str] = field(default_factory=set)
    # Other workspaces this one depends on (keys of `NpmTree.importers`).
    # `tooling/eslint` declares eslint as a runtime dependency of its own, but
    # the apps that use it list it under devDependencies: following these
    # links is what keeps eslint out of "runtime".
    links_runtime: set[str] = field(default_factory=set)
    links_dev: set[str] = field(default_factory=set)


@dataclass
class NpmTree:
    """One or more lockfiles' worth of resolved packages, importers and edges."""

    packages: set[tuple[str, str]] = field(default_factory=set)   # (name, version)
    importers: dict[str, Importer] = field(default_factory=dict)  # dir relative to repo -> deps
    edges: dict[str, set[str]] = field(default_factory=dict)      # name -> child names

    def merge(self, other: NpmTree) -> None:
        self.packages |= other.packages
        for key, imp in other.importers.items():
            mine = self.importers.setdefault(key, Importer())
            mine.runtime |= imp.runtime
            mine.dev |= imp.dev
            mine.links_runtime |= imp.links_runtime
            mine.links_dev |= imp.links_dev
        for name, children in other.edges.items():
            self.edges.setdefault(name, set()).update(children)

    def versions(self) -> dict[str, set[str]]:
        out: dict[str, set[str]] = {}
        for name, version in self.packages:
            out.setdefault(name, set()).add(version)
        return out


def _clean_version(raw: object) -> str | None:
    """`4.29.1(peer@1.0.0)` -> `4.29.1`; `link:../db` -> None (not a registry package)."""
    text = str(raw or "").strip()
    if not text or LOCAL_SPEC.match(text):
        return None
    text = text.split("(", 1)[0]
    # pnpm v5 peer suffix: `1.2.3_react@18.2.0`
    text = text.split("_", 1)[0]
    return text if re.match(r"^\d", text) else None


def _split_pnpm_key(key: str) -> tuple[str, str] | None:
    """
    Package keys across pnpm lockfile versions:
    v5 `/@scope/name/1.2.3`, v6 `/@scope/name@1.2.3(peer@1)`, v9 `@scope/name@1.2.3(peer@1)`.
    """
    key = key.strip().lstrip("/").split("(", 1)[0]
    if not key:
        return None
    v5 = re.match(r"^((?:@[^/@]+/)?[^/@]+)/(\d[^/]*)$", key)
    if v5:
        name, version = v5.group(1), v5.group(2)
    else:
        at = key.rfind("@")
        if at <= 0:
            return None
        name, version = key[:at], key[at + 1:]
    version = _clean_version(version)
    if not name or not version:
        return None
    return name.lower(), version


def _pnpm_dep_map(section: object) -> dict[str, object]:
    """v6/v9 write `name: {specifier, version}`; v5 writes `name: version`."""
    out: dict[str, object] = {}
    for name, meta in (section or {}).items() if isinstance(section, dict) else []:
        out[str(name).lower()] = meta.get("version") if isinstance(meta, dict) else meta
    return out


def _child_name(name: str, version: object) -> str:
    """An alias (`string-width-cjs: /string-width@4.2.3`) installs the aliased package."""
    text = str(version or "")
    if text.startswith(("/", "npm:")) or ("@" in text[1:] and not re.match(r"^\d", text)):
        split = _split_pnpm_key(text.removeprefix("npm:"))
        if split:
            return split[0]
    return name


def parse_pnpm_tree(text: str) -> NpmTree | None:
    try:
        data = yaml.load(text, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
    except yaml.YAMLError:
        return None
    if not isinstance(data, dict):
        return None

    tree = NpmTree()
    importers = data.get("importers")
    if not isinstance(importers, dict):
        # A single-package lockfile keeps its importer's sections at the top.
        importers = {".": data}
    for key, body in importers.items():
        if not isinstance(body, dict):
            continue
        imp = tree.importers.setdefault(str(key), Importer())
        for section, bucket, links in (("dependencies", imp.runtime, imp.links_runtime),
                                       ("optionalDependencies", imp.runtime, imp.links_runtime),
                                       ("devDependencies", imp.dev, imp.links_dev)):
            for name, version in _pnpm_dep_map(body.get(section)).items():
                if str(version).startswith("link:"):
                    links.add(_join(str(key), str(version)[5:]))
                elif _clean_version(version) or str(version).startswith(("/", "npm:")):
                    bucket.add(_child_name(name, version))

    # v9 splits metadata (`packages`) from the resolved graph (`snapshots`);
    # earlier versions keep both under `packages`.
    for section in ("packages", "snapshots"):
        for key, meta in (data.get(section) or {}).items():
            split = _split_pnpm_key(str(key))
            if not split:
                continue
            name, version = split
            tree.packages.add((name, version))
            if isinstance(meta, dict):
                children = tree.edges.setdefault(name, set())
                for dep_section in ("dependencies", "optionalDependencies"):
                    for child, child_version in _pnpm_dep_map(meta.get(dep_section)).items():
                        children.add(_child_name(child, child_version))
    return tree


def _join(base: str, rel: str) -> str:
    """`apps/api` + `../../packages/db` -> `packages/db`; "." is the root."""
    parts = [p for p in base.split("/") if p not in ("", ".")]
    for piece in rel.split("/"):
        if piece == "..":
            if parts:
                parts.pop()
        elif piece not in ("", "."):
            parts.append(piece)
    return "/".join(parts) or "."


def parse_package_lock_tree(text: str) -> NpmTree | None:
    """npm's v2/v3 lockfile. v1 has no importer split and falls back to the manifest."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return None
    packages = data.get("packages")
    if not isinstance(packages, dict):
        return None

    # Workspace packages appear as `node_modules/<name>` links to their directory.
    workspaces = {
        path.rsplit("node_modules/", 1)[-1].lower(): _join(".", str(meta.get("resolved") or ""))
        for path, meta in packages.items()
        if isinstance(meta, dict) and meta.get("link") and "node_modules/" in path
    }
    tree = NpmTree()
    for path, meta in packages.items():
        if not isinstance(meta, dict):
            continue
        if "node_modules/" not in path:
            # "" is the root project, anything else a workspace directory.
            imp = tree.importers.setdefault(path or ".", Importer())
            for section, bucket, links in (("dependencies", imp.runtime, imp.links_runtime),
                                           ("optionalDependencies", imp.runtime, imp.links_runtime),
                                           ("devDependencies", imp.dev, imp.links_dev)):
                for name, spec in (meta.get(section) or {}).items():
                    name = str(name).lower()
                    if name in workspaces:
                        links.add(workspaces[name])
                    elif not LOCAL_SPEC.match(str(spec)):
                        bucket.add(name)
            continue
        if meta.get("link"):
            continue  # a workspace package symlinked into node_modules
        name = str(meta.get("name") or path.rsplit("node_modules/", 1)[-1]).lower()
        version = _clean_version(meta.get("version"))
        if not version:
            continue
        tree.packages.add((name, version))
        children = tree.edges.setdefault(name, set())
        for section in ("dependencies", "optionalDependencies", "peerDependencies"):
            children.update(str(c).lower() for c in (meta.get(section) or {}))
    return tree


TREE_PARSERS = {
    "pnpm-lock.yaml": parse_pnpm_tree,
    "package-lock.json": parse_package_lock_tree,
    "npm-shrinkwrap.json": parse_package_lock_tree,
}
