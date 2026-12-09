"""
Architecture map and logic checks, from ArchLens.

ArchLens (github.com/Holmsbergsviti/ArchLens, pinned in the Dockerfile) reads a
checkout and builds a model of the application: its services, the components
behind each entry point, the databases, queues and outside systems they use,
and every flow from an entry point through them. On the code of each method it
also runs logic checks (races on a balance, inputs without a lower bound,
states that skip a workflow, conditions that can never be true...).

This scanner runs on every scan, in every mode. It does two things:

- returns the logic checks as findings (category "logic"), which are scored
  like any other finding;
- keeps the model (`self.model`), which the worker stores with the scan, and
  onto which every finding of the scan is pinned (`pin_findings`).

ArchLens is a Node program. It runs in a subprocess with a time limit and
an environment that carries no secrets. If Node or ArchLens is missing, or the
run fails, the scanner returns nothing and the scan goes on without a map.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from app.core.config import settings
from app.core.logging import get_logger
from app.scanners.base import RawFinding, ScannerBase

logger = get_logger(__name__)

RUNNER = Path(__file__).with_name("runner.js")

# Rules that describe a way to abuse the application's business logic (take
# more than was paid for, skip a step, act twice). The rest are correctness
# bugs: real, but they need something else to go wrong before they hurt.
BUSINESS_RULES = frozenset({
    "lost-update",          # CWE-362 check-then-write race
    "missing-lower-bound",  # CWE-840 / CWE-20 negative quantities and amounts
    "state-bypass",         # CWE-841 finished record moved on again
    "int32-overflow",       # CWE-190 total wraps around
    "discount-stacking",    # CWE-837 same code applied twice
    "self-transfer",        # CWE-840 source and target the same
    "can-go-negative",      # CWE-191 stock or balance below zero
    "wrong-quantity-guard",  # CWE-840 reserves what is not free
    "invariant-gap",        # CWE-840 a check skipped on one write path
    "money-truncation",     # CWE-682 cents lost on every payment
})

# ArchLens severity -> Vemirix severity. ArchLens "info" (its notes) are
# style-level and are not reported.
_SEVERITY = {
    True: {"error": "high", "warn": "medium"},
    False: {"error": "medium", "warn": "low"},
}

# The stored model is capped; past this, method logic trees (the largest part,
# only needed for the details panel) are dropped first.
MAX_MODEL_BYTES = 8 * 1024 * 1024


def archlens_available() -> bool:
    """True when Node and the pinned ArchLens are installed on this machine."""
    return bool(shutil.which(settings.archlens_node)) and (
        Path(settings.archlens_dir) / "src" / "analyzer" / "index.js"
    ).is_file()


def _subprocess_env() -> dict[str, str]:
    """A minimal environment: ArchLens needs no credentials, so it gets none."""
    env = {k: os.environ[k] for k in ("PATH", "LANG", "LC_ALL", "TZ") if k in os.environ}
    env["NODE_OPTIONS"] = f"--max-old-space-size={settings.archlens_max_memory_mb}"
    env["NO_COLOR"] = "1"
    return env


def relativize(model: dict[str, Any], repo_dir: Path) -> dict[str, Any]:
    """
    Make every path in the model relative to the repository root.

    ArchLens gives each service an absolute root and each file relative to its
    service. Vemirix findings are relative to the repository, and the
    worker's temporary clone path must not be stored or shown.
    """
    repo = Path(repo_dir).resolve()
    prefixes: dict[str, str] = {}
    for svc in model.get("services") or []:
        root = svc.get("root")
        prefix = ""
        if isinstance(root, str) and root:
            try:
                rel = Path(root).resolve().relative_to(repo).as_posix()
                prefix = "" if rel == "." else rel
            except ValueError:
                prefix = ""
        prefixes[str(svc.get("id"))] = prefix
        svc["root"] = prefix

    def walk(obj: Any, svc: str | None) -> None:
        if isinstance(obj, dict):
            s = obj.get("service")
            if isinstance(s, str) and s in prefixes:
                svc = s
            f = obj.get("file")
            if isinstance(f, str) and f and svc is not None and not f.startswith("/"):
                p = prefixes.get(svc, "")
                if p and not f.startswith(p + "/"):
                    obj["file"] = f"{p}/{f}"
            for v in obj.values():
                if isinstance(v, (dict, list)):
                    walk(v, svc)
        elif isinstance(obj, list):
            for v in obj:
                walk(v, svc)

    for key in ("nodes", "links", "flows", "findings", "groups"):
        walk(model.get(key), None)
    meta = model.setdefault("meta", {})
    meta.pop("root", None)
    meta.pop("roots", None)
    return model


def _shrink(model: dict[str, Any]) -> dict[str, Any]:
    """Drop per-method logic trees when the model is too large to store."""
    if len(json.dumps(model)) <= MAX_MODEL_BYTES:
        return model
    for node in model.get("nodes") or []:
        for m in node.get("methods") or []:
            m.pop("logic", None)
    model.setdefault("meta", {})["logicDropped"] = True
    return model


def _snippet(f: dict[str, Any]) -> str | None:
    sn = f.get("snippet") or {}
    lines = sn.get("lines")
    if not isinstance(lines, list) or not lines:
        return None
    start = int(sn.get("from") or 1)
    return "\n".join(f"{start + i}: {line}" for i, line in enumerate(lines)).rstrip()


def logic_findings(model: dict[str, Any], ignore=None) -> list[RawFinding]:
    """The model's logic-check findings as Vemirix raw findings."""
    rules = model.get("rules") or {}
    out: list[RawFinding] = []
    for f in model.get("findings") or []:
        rule_id = str(f.get("rule") or "")
        business = rule_id in BUSINESS_RULES
        severity = _SEVERITY[business].get(str(f.get("severity")))
        if severity is None:
            continue
        path = f.get("file")
        if ignore is not None and isinstance(path, str) and ignore.matches(path):
            continue
        rule = rules.get(rule_id) or {}
        cwe = rule.get("cwe")
        where = f" in {f['component']}.{f['method']}()" if f.get("component") and f.get("method") else ""
        description = str(f.get("message") or "").strip() + where + "."
        if rule.get("why"):
            description += "\n\n" + str(rule["why"])
        if cwe:
            description += f"\n\n{cwe}"
        line = f.get("line")
        out.append(RawFinding(
            scanner="archlens",
            severity=severity,
            category="logic",
            title=str(f.get("title") or rule.get("name") or rule_id),
            description=description,
            file_path=path if isinstance(path, str) else None,
            line_start=line if isinstance(line, int) else None,
            line_end=line if isinstance(line, int) else None,
            evidence=_snippet(f),
            remediation=rule.get("fix"),
            extra={
                # Solver findings are proved from the code's own checks.
                "confidence": "high" if f.get("solver") else "medium",
                "rule": rule_id,
            },
        ))
    return out


class ArchitectureScanner(ScannerBase):
    """Runs ArchLens; findings from its logic checks, model kept on `self.model`."""

    name = "architecture"

    def __init__(self, repo_path: Path, ignore=None) -> None:
        super().__init__(repo_path, ignore=ignore)
        self.model: dict[str, Any] | None = None

    def run_model(self) -> dict[str, Any] | None:
        if not archlens_available():
            logger.warning(
                "ArchLens not installed; scan has no architecture map",
                node=settings.archlens_node, archlens_dir=settings.archlens_dir,
            )
            return None
        with tempfile.TemporaryDirectory(prefix="vemirix-arch-") as tmp:
            out = Path(tmp) / "model.json"
            try:
                proc = subprocess.run(  # noqa: S603 - fixed argv, no shell
                    [settings.archlens_node, str(RUNNER), settings.archlens_dir,
                     str(self.repo_path), str(out)],
                    cwd=tmp, env=_subprocess_env(), capture_output=True, text=True,
                    timeout=settings.archlens_timeout_seconds,
                )
            except subprocess.TimeoutExpired:
                logger.warning("ArchLens timed out", seconds=settings.archlens_timeout_seconds)
                return None
            if proc.returncode != 0 or not out.is_file():
                logger.warning("ArchLens failed", code=proc.returncode, stderr=proc.stderr[-500:])
                return None
            model = json.loads(out.read_text(encoding="utf-8"))
        return _shrink(relativize(model, self.repo_path))

    def scan(self) -> list[RawFinding]:
        self.model = self.run_model()
        if not self.model:
            return []
        return logic_findings(self.model, ignore=self.ignore)


# ── Pinning findings to the map ───────────────────────────────────────────────

def pin_index(model: dict[str, Any] | None):
    """
    A function that places a finding on the map: (file_path, line) -> node id.

    A finding goes to the component whose source file and line range hold it;
    else to the smallest component in that file; else to the service whose
    folder holds the file; else, when the repository is one service, to that
    service (dependency manifests, deployed-site checks). Returns None when the
    finding has nowhere to go. Service ids never contain ':', component ids do.
    """
    if not model:
        return lambda file_path, line: None
    by_file: dict[str, list[tuple[int, int, str]]] = {}
    for n in model.get("nodes") or []:
        if n.get("category") != "component" or not isinstance(n.get("file"), str):
            continue
        start = int(n.get("line") or 0)
        end = int(n.get("endLine") or 0) or 10**9
        by_file.setdefault(n["file"], []).append((start, end, n["id"]))
    services = [(str(s.get("root") or ""), str(s["id"])) for s in model.get("services") or [] if s.get("id")]
    # Deepest folder first, so a nested service wins over its parent.
    services.sort(key=lambda s: -len(s[0]))
    only = services[0][1] if len(services) == 1 else None

    def pin(file_path: str | None, line: int | None) -> str | None:
        if file_path:
            comps = by_file.get(file_path)
            if comps:
                if line:
                    inside = [c for c in comps if c[0] <= line <= c[1]]
                    if inside:
                        return min(inside, key=lambda c: c[1] - c[0])[2]
                return min(comps, key=lambda c: c[1] - c[0])[2]
            for root, sid in services:
                if not root or file_path == root or file_path.startswith(root + "/"):
                    return sid
        return only

    return pin


# ── Reading the map ───────────────────────────────────────────────────────────

_FLOW_KIND = {
    "http": "HTTP route",
    "consumer": "message consumer",
    "schedule": "scheduled task",
    "startup": "startup hook",
    "e2e": "end-to-end flow",
}


def _flow_label(f: dict[str, Any]) -> str:
    http = f.get("http") or {}
    if http.get("verb") and http.get("path"):
        return f"{http['verb']} {http['path']}"
    return str(f.get("name") or f.get("id") or "?")


def entry_points(model: dict[str, Any] | None, node_id: str | None) -> dict[str, list[str]]:
    """Entry points whose flow passes through `node_id`, by kind ("HTTP route": [...])."""
    out: dict[str, list[str]] = {}
    if not model or not node_id:
        return out
    for f in model.get("flows") or []:
        steps = f.get("steps") or []
        if f.get("entry") == node_id or any(s.get("to") == node_id or s.get("from") == node_id for s in steps):
            kind = _FLOW_KIND.get(str(f.get("kind")), str(f.get("kind") or "flow"))
            label = _flow_label(f)
            if label not in out.setdefault(kind, []):
                out[kind].append(label)
    return out


def describe_reach(model: dict[str, Any] | None, file_path: str | None, line: int | None) -> str | None:
    """
    One line for a reader (or the triage agent): the component a location is
    in and what reaches it. None when the scan has no map.
    """
    if not model:
        return None
    node_id = pin_index(model)(file_path, line)
    if not node_id or ":" not in node_id:
        return "Not inside a component on the architecture map (module-level code, config or a file the map does not cover)."
    node = next((n for n in model.get("nodes") or [] if n.get("id") == node_id), {})
    name = node.get("label") or node.get("name") or node_id
    kind = node.get("tag") or node.get("kind") or "component"
    reach = entry_points(model, node_id)
    if not reach:
        extra = " It is marked unused." if node.get("unused") else ""
        return f"In {name} ({kind}). No entry point on the map reaches it.{extra}"
    parts = []
    for k, labels in reach.items():
        shown = ", ".join(labels[:6]) + (f" and {len(labels) - 6} more" if len(labels) > 6 else "")
        parts.append(f"{k}s: {shown}")
    return f"In {name} ({kind}). Reached from " + "; ".join(parts) + "."


# A real outside system is a host ("api.github.com"), a configured service
# ("payment-service") or a store ("PostgreSQL · app"). Anything with code
# punctuation in it is an expression ArchLens could not resolve.
_EXTERNAL_NAME = re.compile(r"^[\w][\w.\- ·:/]*$")
_RUNTIME_URL = "other HTTP endpoints (URL set at runtime)"


def _external_systems(ext: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Outside systems for a reader: named ones first, unresolved URLs folded into one line."""
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    runtime = False
    for n in ext:
        name = str(n.get("label") or n.get("name") or "").strip()
        if name in ("", "external-api") or not _EXTERNAL_NAME.match(name):
            runtime = runtime or n.get("kind") == "external"
            continue
        if name.lower() in seen:
            continue
        seen.add(name.lower())
        out.append({"name": name, "kind": n.get("kind")})
    if runtime:
        out.append({"name": _RUNTIME_URL, "kind": "external"})
    return out


def summary(model: dict[str, Any], node_findings: dict[str, int] | None = None) -> dict[str, Any]:
    """A compact digest of the map: services, entry points, outside systems, busiest components."""
    nodes = model.get("nodes") or []
    comps = [n for n in nodes if n.get("category") == "component"]
    ext = [n for n in nodes if n.get("category") == "external"]
    flows = model.get("flows") or []
    entries: dict[str, list[str]] = {}
    for f in flows:
        kind = _FLOW_KIND.get(str(f.get("kind")), str(f.get("kind") or "flow"))
        if f.get("kind") == "e2e":
            continue
        entries.setdefault(kind, []).append(_flow_label(f))
    counts = node_findings or {}
    hot = sorted(
        ({"id": n["id"], "name": n.get("label") or n.get("name"), "kind": n.get("tag") or n.get("kind"),
          "file": n.get("file"), "findings": counts.get(n["id"], 0)} for n in comps),
        key=lambda c: -c["findings"],
    )
    return {
        "services": [
            {"id": s.get("id"), "name": s.get("name") or s.get("id"), "root": s.get("root") or "",
             "stack": s.get("stack") or []}
            for s in model.get("services") or []
        ],
        "components": len(comps),
        "unused_components": sum(1 for n in comps if n.get("unused")),
        "entry_points": entries,
        "external": _external_systems(ext),
        "components_with_findings": [c for c in hot if c["findings"]][:15],
    }
