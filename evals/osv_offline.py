"""
OSV answers for the external eval when api.osv.dev cannot be reached.

OSV publishes its whole database as one zip per ecosystem on a public bucket
(https://google.github.io/osv.dev/data/#data-dumps). This module downloads that
zip once, indexes it by package name, and answers "which advisories affect
name@version" the way the API would, so the dependency half of the blind test
also runs in sandboxes that only allow *.googleapis.com.

Eval-only. Production keeps asking the live API (app/scanners/python/deps.py):
the version comparison here is a close approximation of each ecosystem's rules,
good for pinned versions of well-known packages, not a replacement for OSV.
"""
from __future__ import annotations

import json
import pickle
import re
import urllib.request
import zipfile
from pathlib import Path

_BUCKET = "https://osv-vulnerabilities.storage.googleapis.com/{eco}/all.zip"


class OfflineOSV:
    def __init__(self, cache: Path):
        self.cache = cache
        self._index: dict[str, dict[str, list[str]]] = {}
        self._zips: dict[str, zipfile.ZipFile] = {}

    def _load(self, eco: str) -> dict[str, list[str]]:
        if eco in self._index:
            return self._index[eco]
        self.cache.mkdir(parents=True, exist_ok=True)
        zpath = self.cache / f"osv-{eco}.zip"
        ipath = self.cache / f"osv-{eco}.index"
        if not zpath.exists():
            print(f"  downloading OSV {eco} database ...", flush=True)
            urllib.request.urlretrieve(_BUCKET.format(eco=eco), zpath)  # noqa: S310 (fixed https host)
            ipath.unlink(missing_ok=True)
        zf = zipfile.ZipFile(zpath)
        if ipath.exists():
            index = pickle.loads(ipath.read_bytes())  # noqa: S301 (our own cache file)
        else:
            index: dict[str, list[str]] = {}
            for member in zf.namelist():
                if member.startswith("MAL-"):
                    continue  # malicious-package reports: never on a pinned real version
                doc = json.loads(zf.read(member))
                for aff in doc.get("affected", []) or []:
                    name = (aff.get("package") or {}).get("name")
                    if name:
                        index.setdefault(_norm(eco, name), []).append(member)
            ipath.write_bytes(pickle.dumps(index))
        self._zips[eco] = zf
        self._index[eco] = index
        return index

    def query(self, name: str, version: str, eco: str) -> list[dict]:
        index = self._load(eco)
        out = []
        for member in dict.fromkeys(index.get(_norm(eco, name), [])):
            doc = json.loads(self._zips[eco].read(member))
            if doc.get("withdrawn"):
                continue
            if any(_affects(aff, eco, name, version) for aff in doc.get("affected", []) or []):
                out.append(doc)
        return out


def _norm(eco: str, name: str) -> str:
    if eco == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    if eco in ("NuGet", "Packagist"):
        return name.lower()
    return name


def _affects(aff: dict, eco: str, name: str, version: str) -> bool:
    if _norm(eco, (aff.get("package") or {}).get("name", "")) != _norm(eco, name):
        return False
    if version in (aff.get("versions") or []):
        return True
    key = _key(version)
    for rng in aff.get("ranges", []) or []:
        if rng.get("type") not in ("SEMVER", "ECOSYSTEM"):
            continue
        affected = False
        for ev in rng.get("events", []):
            if "introduced" in ev:
                if ev["introduced"] == "0" or _key(ev["introduced"]) <= key:
                    affected = True
            elif "fixed" in ev and _key(ev["fixed"]) <= key:
                affected = False
            elif "last_affected" in ev and _key(ev["last_affected"]) < key:
                affected = False
            elif "limit" in ev and _key(ev["limit"]) <= key:
                affected = False
        if affected:
            return True
    return False


_QUALIFIER = {"alpha": -4, "a": -4, "beta": -3, "b": -3, "milestone": -2, "m": -2, "rc": -1, "cr": -1,
              "snapshot": -1, "pre": -1, "dev": -5, "final": 0, "ga": 0, "release": 0, "sp": 1}


def _key(v: str) -> tuple:
    """Order versions across ecosystems: numbers numerically, pre-releases first."""
    v = v.lstrip("vV").split("+", 1)[0]
    parts: list[tuple[int, int | str]] = []
    for tok in re.findall(r"\d+|[A-Za-z]+", v):
        if tok.isdigit():
            parts.append((1, int(tok)))
        else:
            parts.append((0, _QUALIFIER.get(tok.lower(), -1)))
    while parts and parts[-1] in ((1, 0), (0, 0)):
        parts.pop()  # 1.0.0 == 1, 4.0.1.Final == 4.0.1
    # A trailing release marker sorts after any pre-release of the same numbers.
    return tuple(parts) + ((2, 0),)
