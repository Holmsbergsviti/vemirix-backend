"""
How much one advisory matters for one repository, and which frameworks are past
end of life.

The advisory database rates a vulnerability for the worst deployment it can
imagine. A report that repeats that rating for every package in a lockfile is
how Botsmith, a repository with nothing exploitable in it, came out 100/Critical
on its first scan. Three judgements bring an advisory down to what it means
here, and each one is written into the finding so a reader can disagree:

- **Conditional advisories.** Text such as "the following MUST ALL be true" or
  "only apps that ..." means the bug needs a configuration most users do not
  have. One severity step down, medium confidence.
- **Prototype-pollution gadgets.** These need a *separate* bug that pollutes
  `Object.prototype` first. One step down.
- **Node-only advisories on browser-only packages.** An advisory about axios's
  HTTP/2 adapter or `NO_PROXY` handling has nothing to run on in a Vite bundle.
  Down to low, low confidence -- reported, never hidden.

None of these removes a finding. The version match is still a fact, and the
upgrade is still the fix.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]


def step_down(severity: str, steps: int = 1, floor: str = "low") -> str:
    """Lower a severity by `steps`, never below `floor` (and never raise one already below it)."""
    i = SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else 2
    f = SEVERITY_ORDER.index(floor)
    return severity if i <= f else SEVERITY_ORDER[max(i - steps, f)]


def worst(severities) -> str:
    return max(severities, key=lambda s: SEVERITY_ORDER.index(s) if s in SEVERITY_ORDER else 2, default="info")


_CONDITIONAL = re.compile(
    r"following\s+MUST\s+ALL\s+be\s+true"
    r"|\bonly\s+(?:apps|applications|users|deployments|projects|servers)\s+(?:that|who|which|using|with)\b"
    r"|\b(?:applications|apps|deployments)\s+are\s+(?:only\s+)?affected\s+(?:only\s+)?(?:when|if)\b"
    r"|\bonly\s+affects?\s+(?:applications|apps|users|deployments|code|projects)\b"
    r"|\bis\s+only\s+exploitable\b"
    r"|\bwhen\s+(?:an|the)\s+application\s+(?:configures|uses|sets|passes|enables)\b"
    r"|\bif\s+application\s+code\s+allows\b"
    r"|\bnon-default\s+(?:configuration|option|setting)",
    re.IGNORECASE,
)
_GADGET = re.compile(
    r"prototype[- ]pollution\s+gadget|gadget\s+for\s+prototype|already\s+(?:been\s+)?polluted"
    r"|read-side\s+prototype|inherited\s+(?:properties|`?Object\.prototype)",
    re.IGNORECASE,
)
_NODE_ONLY = re.compile(
    r"\bNode(?:\.js)?\s+(?:HTTP|http)\b|\bnode\s+http\s+adapter|\bHTTP/2\b|\bhttp2\b|\bNO_PROXY\b"
    r"|\bproxy\s+(?:controls|exclusion|environment)|\bfromDataURI\b|\bfor\s+Node\.js\b"
    r"|\bserver-side\b|\bchild_process\b|\bfile\s*system\b|\bfs\.\w+",
    re.IGNORECASE,
)
_BROWSER = re.compile(r"\bbrowser\b|\bXSS\b|cross-site|\bXSRF\b|\bCSRF\b|\bcookie|\bDOM\b|open\s+redirect",
                      re.IGNORECASE)


@dataclass(frozen=True)
class Judgement:
    severity: str
    confidence: str             # "high" | "medium" | "low"
    note: str | None = None     # why it was lowered, shown to the reader


def judge_advisory(severity: str, text: str, *, browser_only: bool) -> Judgement:
    if browser_only and _NODE_ONLY.search(text) and not _BROWSER.search(text):
        return Judgement(
            "low" if severity != "info" else "info", "low",
            "concerns Node.js code paths; this package is only used in a browser bundle",
        )
    if _GADGET.search(text):
        return Judgement(step_down(severity), "medium",
                         "a prototype-pollution gadget: needs a separate pollution bug first")
    if _CONDITIONAL.search(text):
        return Judgement(step_down(severity), "medium",
                         "applies only under a specific configuration the advisory names")
    return Judgement(severity, "high")


# ── End of life ─────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class EndOfLife:
    ecosystem: str
    anchor: str                 # the package whose version decides
    label: str                  # human name
    supported_from: tuple[int, ...]   # first version line still getting security fixes
    since: str                  # when the newest unsupported line lost support, with its preposition
    upgrade_to: str
    family_prefixes: tuple[str, ...]  # its plugins and companions, upgraded together

    def family(self, names) -> set[str]:
        return {n for n in names if n == self.anchor or n.startswith(self.family_prefixes)}


# Kept short and dated on purpose: an entry here claims nobody will ship a
# security fix for that line any more, so each one was checked against the
# project's own published support policy.
END_OF_LIFE: tuple[EndOfLife, ...] = (
    EndOfLife("npm", "fastify", "Fastify", (5,), "on 30 June 2025", "Fastify 5 and the matching @fastify/* plugins",
              ("@fastify/", "fastify-")),
    EndOfLife("npm", "vue", "Vue", (3,), "on 31 December 2023", "Vue 3", ("vue-router", "vuex", "vue-template-compiler")),
    EndOfLife("npm", "angular", "AngularJS", (2,), "on 31 December 2021", "Angular", ("angular-",)),
    EndOfLife("PyPI", "django", "Django", (5, 2), "in April 2026", "Django 5.2 LTS or later", ()),
    EndOfLife("Maven", "org.springframework.boot:spring-boot", "Spring Boot", (3,), "on 24 November 2023",
              "Spring Boot 3", ("org.springframework.boot:",)),
)


def version_tuple(version: str) -> tuple[int, ...]:
    parts = []
    for piece in re.split(r"[.\-+]", version.lstrip("v")):
        if not piece.isdigit():
            break
        parts.append(int(piece))
    return tuple(parts)


def end_of_life_for(ecosystem: str, name: str, version: str) -> EndOfLife | None:
    for eol in END_OF_LIFE:
        if eol.ecosystem != ecosystem:
            continue
        if eol.ecosystem == "Maven":
            # Spring Boot is declared through starters; any boot artifact carries the version.
            if not name.startswith("org.springframework.boot:"):
                continue
        elif name != eol.anchor:
            continue
        found = version_tuple(version)
        if found and found < eol.supported_from:
            return eol
    return None
