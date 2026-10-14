"""
Scoring: match scanner output against labelled ground truth.

The vocabulary matters, because the interesting number is not accuracy.

  true positive    a labelled issue that was reported
  false negative   a labelled issue that was missed
  false positive   a labelled TRAP that was reported — code we asserted is fine
  duplicate        an extra report of an issue already matched
  unlabelled       a report matching neither an expectation nor a trap

`unlabelled` is deliberately NOT counted as a false positive. A finding nobody
has judged yet is unjudged, not wrong — treating it as wrong would let the
harness reward a scanner for staying silent about things the labeller simply
had not considered. Unlabelled findings are surfaced for triage instead, which
is how the corpus grows.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Match:
    label_id: str
    file: str
    line: int | None
    reported_severity: str
    expected_severity: str

    @property
    def severity_delta(self) -> int:
        """Negative: reported milder than it is. Positive: reported harsher."""
        return SEVERITY_RANK.get(self.expected_severity, 9) - SEVERITY_RANK.get(
            self.reported_severity, 9
        )


@dataclass
class CaseResult:
    case: str
    true_positives: list[Match] = field(default_factory=list)
    false_negatives: list[dict[str, Any]] = field(default_factory=list)
    false_positives: list[dict[str, Any]] = field(default_factory=list)
    duplicates: list[dict[str, Any]] = field(default_factory=list)
    unlabelled: list[dict[str, Any]] = field(default_factory=list)
    reported_total: int = 0
    # Only set when the triage agent ran: findings it suppressed, matched
    # against the labels. Not counted in precision or recall.
    wrongly_dismissed: list[dict[str, Any]] = field(default_factory=list)
    rightly_dismissed: list[str] = field(default_factory=list)

    @property
    def expected_total(self) -> int:
        return len(self.true_positives) + len(self.false_negatives)


def _same_file(reported: str | None, label: str) -> bool:
    if not reported:
        return False
    return reported.replace("\\", "/") == label.replace("\\", "/")


def _candidates(
    labels_list: list[dict[str, Any]],
    findings: list[Any],
    line_tolerance: int,
) -> list[tuple[int, int, int, bool]]:
    """
    Every (label, finding) pair that could legitimately correspond.

    Returns (label_idx, finding_idx, line_distance, label_was_specific).
    A label is "specific" when it carries a `match` hint, which pins it to a
    rule rather than just a line — needed when two distinct issues sit on the
    same line and only the title tells them apart.
    """
    pairs = []
    for li, label in enumerate(labels_list):
        hint = (label.get("match") or "").lower()
        for fi, f in enumerate(findings):
            if not _same_file(f.file_path, label["file"]):
                continue
            if hint and hint not in (f.title or "").lower():
                continue
            if label.get("line") is None or f.line_start is None:
                distance = 0
            else:
                distance = abs(f.line_start - label["line"])
                if distance > line_tolerance:
                    continue
            pairs.append((li, fi, distance, bool(hint)))
    # Specific labels bind first, then the closest line wins. Without this,
    # three secrets on adjacent lines cross-match and two get reported missed.
    pairs.sort(key=lambda p: (not p[3], p[2]))
    return pairs


def score_case(
    case: str,
    labels: dict[str, Any],
    findings: list[Any],
    line_tolerance: int = 2,
) -> CaseResult:
    """
    Match findings to labels.

    Expectations are assigned first — a report that could satisfy both an
    expectation and a trap is credited, not punished. Assignment is greedy by
    (specificity, line distance) so each label claims its own nearest report
    rather than swallowing its neighbour's.
    """
    result = CaseResult(case=case, reported_total=len(findings))
    expected = labels.get("expected", [])
    claimed: set[int] = set()
    matched_label: dict[int, int] = {}  # label_idx -> finding_idx

    for li, fi, _distance, _specific in _candidates(expected, findings, line_tolerance):
        if li in matched_label or fi in claimed:
            continue
        matched_label[li] = fi
        claimed.add(fi)

    for li, exp in enumerate(expected):
        fi = matched_label.get(li)
        if fi is None:
            result.false_negatives.append(exp)
            continue
        result.true_positives.append(
            Match(
                label_id=exp["id"],
                file=exp["file"],
                line=exp.get("line"),
                reported_severity=findings[fi].severity,
                expected_severity=exp.get("severity", findings[fi].severity),
            )
        )

    # An unclaimed report sitting on top of an issue already counted is a
    # duplicate of it — the same problem described a second time.
    for fi, f in enumerate(findings):
        if fi in claimed:
            continue
        nearest: tuple[int, str] | None = None
        for li, exp in enumerate(expected):
            if li not in matched_label or not _same_file(f.file_path, exp["file"]):
                continue
            if exp.get("line") is None or f.line_start is None:
                distance = 0
            else:
                distance = abs(f.line_start - exp["line"])
                if distance > line_tolerance:
                    continue
            if nearest is None or distance < nearest[0]:
                nearest = (distance, exp["id"])
        if nearest is not None:
            claimed.add(fi)
            result.duplicates.append(
                {
                    "label_id": nearest[1],
                    "title": f.title,
                    "scanner": f.scanner,
                    "file": f.file_path,
                    "line": f.line_start,
                }
            )

    for trap in labels.get("traps", []):
        hint = (trap.get("match") or "").lower()
        for fi, f in enumerate(findings):
            if fi in claimed or not _same_file(f.file_path, trap["file"]):
                continue
            if hint and hint not in (f.title or "").lower():
                continue
            if trap.get("line") is not None and f.line_start is not None:
                if abs(f.line_start - trap["line"]) > line_tolerance:
                    continue
            claimed.add(fi)
            result.false_positives.append(
                {
                    "trap_id": trap["id"],
                    "title": f.title,
                    "scanner": f.scanner,
                    "severity": f.severity,
                    "file": f.file_path,
                    "line": f.line_start,
                    "why_wrong": trap["note"],
                }
            )

    for fi, f in enumerate(findings):
        if fi not in claimed:
            result.unlabelled.append(
                {
                    "title": f.title,
                    "scanner": f.scanner,
                    "severity": f.severity,
                    "category": f.category,
                    "file": f.file_path,
                    "line": f.line_start,
                }
            )

    return result


def aggregate(results: list[CaseResult]) -> dict[str, Any]:
    tp = sum(len(r.true_positives) for r in results)
    fn = sum(len(r.false_negatives) for r in results)
    fp = sum(len(r.false_positives) for r in results)
    dup = sum(len(r.duplicates) for r in results)
    unl = sum(len(r.unlabelled) for r in results)
    reported = sum(r.reported_total for r in results)

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0

    # How many reports a user reads per genuine issue. 1.0 is perfect; higher
    # means duplicates and noise are padding the backlog.
    reports_per_issue = reported / tp if tp else float("inf")

    mismatches = [
        {
            "label_id": m.label_id,
            "expected": m.expected_severity,
            "reported": m.reported_severity,
            "delta": m.severity_delta,
        }
        for r in results
        for m in r.true_positives
        if m.severity_delta != 0
    ]

    return {
        "true_positives": tp,
        "false_negatives": fn,
        "false_positives": fp,
        "duplicates": dup,
        "unlabelled": unl,
        "reported_total": reported,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "reports_per_issue": round(reports_per_issue, 2) if tp else None,
        "severity_mismatches": mismatches,
    }
