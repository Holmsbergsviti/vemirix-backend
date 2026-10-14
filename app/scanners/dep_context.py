"""
Where a dependency runs, which decides how much one of its advisories matters.

A CVE plus a version match is a fact. Whether it is a fact about the product
depends on three things this module works out for npm packages:

- **scope** -- `runtime` when a workspace's `dependencies` reach the package,
  `dev` when only `devDependencies` do (test runners, bundlers, linters);
- **browser-only** -- every workspace that reaches it is a browser bundle
  (Vite, webpack, Parcel...) with no server of its own, so advisories about
  Node's HTTP stack, proxies or the file system have nothing to run on;
- **pulled in by** -- the direct dependencies it arrives through, which is
  what a developer actually upgrades.

Without a lockfile graph (yarn, npm v1, a bare package.json) only direct
dependencies can be placed. Anything else is treated as runtime: an unknown
is reported, not discounted.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from app.scanners.npm_tree import Importer, NpmTree

# Present in a workspace's manifest: it is bundled for the browser...
_BUNDLERS = frozenset({
    "vite", "webpack", "parcel", "react-scripts", "@vitejs/plugin-react", "@vitejs/plugin-vue",
    "rollup", "esbuild", "@angular/core", "@angular-devkit/build-angular", "vue", "svelte",
    "@sveltejs/vite-plugin-svelte",
})
# ...unless it also runs a server, in which case it is not browser-only. Next,
# Nuxt, Remix, SvelteKit and Astro render on a server too.
_SERVERS = frozenset({
    "express", "fastify", "koa", "@hapi/hapi", "hapi", "@nestjs/core", "next", "nuxt",
    "@remix-run/node", "@remix-run/server-runtime", "@sveltejs/kit", "astro", "restify",
    "@trpc/server", "hono", "electron", "@angular/ssr", "@angular/platform-server",
})


# Build helpers that run once, at `npm install`, to fetch or compile a native
# addon. bcrypt pulls in node-pre-gyp, which pulls in tar: tar's advisories are
# about extracting archives, and the only archive it ever extracts is bcrypt's
# own prebuilt binary, during install.
_INSTALL_TOOLS = frozenset({
    "@mapbox/node-pre-gyp", "node-pre-gyp", "node-gyp", "prebuild-install", "node-gyp-build-optional-packages",
})


@dataclass
class Placement:
    scope: str                          # "runtime" | "dev"
    direct: bool                        # declared by some workspace itself
    browser_only: bool
    via: list[str] = field(default_factory=list)   # direct deps it arrives through


class NpmContext:
    def __init__(self, tree: NpmTree, manifests: dict[str, dict], has_graph: bool):
        self.tree = tree
        self.has_graph = has_graph
        self.browser_importers = {
            key for key, manifest in manifests.items() if _is_browser_bundle(manifest)
        }
        shipped = _shipped_workspaces(tree.importers)
        runtime_roots = [imp.runtime for key, imp in tree.importers.items() if key in shipped]
        self._runtime = self._reach(runtime_roots, blocked=_INSTALL_TOOLS)
        install_tools = self._reach(runtime_roots) & _INSTALL_TOOLS
        self._dev = self._reach(
            [imp.dev for imp in tree.importers.values()]
            + [imp.runtime for key, imp in tree.importers.items() if key not in shipped]
            + [install_tools]
        )
        self._per_importer = {
            key: self._reach([imp.runtime], blocked=_INSTALL_TOOLS)
            for key, imp in tree.importers.items() if key in shipped
        }
        self._direct = set().union(*(imp.runtime | imp.dev for imp in tree.importers.values()))
        self._closure: dict[str, set[str]] = {}

    def _reach(self, roots, blocked: frozenset[str] = frozenset()) -> set[str]:
        seen: set[str] = set()
        stack = [r for group in roots for r in group if r not in blocked]
        while stack:
            name = stack.pop()
            if name in seen:
                continue
            seen.add(name)
            stack.extend(c for c in self.tree.edges.get(name, ()) if c not in seen and c not in blocked)
        return seen

    def closure(self, name: str) -> set[str]:
        """`name` and everything it pulls in."""
        if name not in self._closure:
            self._closure[name] = self._reach([[name]])
        return self._closure[name]

    def place(self, name: str) -> Placement:
        direct = name in self._direct
        # Dev only when the dev side reaches it and the runtime side provably
        # does not; a package nothing reaches (an alias, a stale entry) stays
        # runtime.
        scope = "dev" if name in self._dev and name not in self._runtime else "runtime"
        users = {key for key, reach in self._per_importer.items() if name in reach}
        browser_only = bool(users) and users <= self.browser_importers
        via: list[str] = []
        if not direct and self.has_graph:
            roots = sorted(r for imp in self.tree.importers.values()
                           for r in (imp.runtime if scope == "runtime" else imp.dev))
            via = [r for r in dict.fromkeys(roots) if name in self.closure(r)][:4]
        return Placement(scope=scope, direct=direct, browser_only=browser_only, via=via)

    def only_through(self, name: str, family: set[str]) -> bool:
        """True when every path from a workspace to `name` passes through `family`."""
        if name in family:
            return True
        if not self.has_graph:
            return False
        roots = [imp.runtime | imp.dev for imp in self.tree.importers.values()]
        return name not in self._reach(roots, blocked=frozenset(family))


def _shipped_workspaces(importers: dict[str, Importer]) -> set[str]:
    """
    Workspaces whose runtime dependencies ship: every workspace nothing else
    depends on (an app, or a library published on its own), and whatever those
    reach through runtime links. A workspace only ever linked as a
    devDependency -- shared lint or test config -- does not ship.
    """
    linked = set().union(*(imp.links_runtime | imp.links_dev for imp in importers.values()))
    # A monorepo's root package.json holds its tooling (turbo, prettier, a test
    # runner) and is never deployed; a single-package repository's root is the
    # product.
    root_ships = len(importers) == 1
    stack = [key for key in importers if key not in linked and (key != "." or root_ships)]
    shipped: set[str] = set()
    while stack:
        key = stack.pop()
        if key in shipped or key not in importers:
            continue
        shipped.add(key)
        stack.extend(importers[key].links_runtime)
    return shipped


def _is_browser_bundle(manifest: dict) -> bool:
    names = set()
    for section in ("dependencies", "devDependencies"):
        names |= {str(n).lower() for n in (manifest.get(section) or {})}
    return bool(names & _BUNDLERS) and not (names & _SERVERS)


def build_npm_context(repo: Path, tree: NpmTree | None, manifests: dict[str, dict]) -> NpmContext:
    """
    `manifests` maps a workspace directory (relative, "." for the root) to its
    parsed package.json. With no lockfile graph the manifests are the importers.
    """
    if tree is not None and tree.importers:
        return NpmContext(tree, manifests, has_graph=True)
    fallback = NpmTree()
    for key, manifest in manifests.items():
        imp = fallback.importers.setdefault(key, Importer())
        for section, bucket in (("dependencies", imp.runtime), ("optionalDependencies", imp.runtime),
                                ("devDependencies", imp.dev)):
            bucket.update(str(n).lower() for n in (manifest.get(section) or {}))
    return NpmContext(fallback, manifests, has_graph=False)


def load_manifest(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}
