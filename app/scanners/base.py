"""
Scanner interface and shared utilities.

Purpose:
- Defines the standard scanner contract (run() → raw findings).
- Provides common helpers (path handling, timeouts, ignore rules).
"""
from __future__ import annotations

import hashlib
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class RawFinding:
    """Unprocessed output from any scanner before normalization."""

    # Classification
    scanner: str           # e.g. "secrets", "deps", "sast"
    severity: str          # scanner-native severity string (normalized on ingest)
    category: str          # maps to FindingCategory constants
    confidence: float = 0.8

    # Content
    title: str = ""
    description: str = ""

    # Location
    file_path: str | None = None
    line_start: int | None = None
    line_end: int | None = None

    # Evidence (masked before storage)
    evidence: str | None = None

    # Remediation hint
    remediation: str | None = None

    # CVE info (for dep scanner)
    cve_id: str | None = None
    cvss_score: float | None = None

    # Arbitrary extra data (not stored, used during normalization)
    extra: dict[str, Any] = field(default_factory=dict)

    def fingerprint(self) -> str:
        """Stable fingerprint for deduplication. Changes when location or rule changes."""
        key = "|".join([
            self.scanner,
            self.category,
            self.title,
            self.file_path or "",
            str(self.line_start or ""),
        ])
        return hashlib.sha256(key.encode()).hexdigest()[:16]


class ScannerBase(ABC):
    """Base class for all security scanners."""

    name: str = "base"

    def __init__(self, repo_path: Path) -> None:
        self.repo_path = repo_path

    @abstractmethod
    def scan(self) -> list[RawFinding]:
        """Run the scanner and return raw findings."""
        ...

    def _relative(self, abs_path: str | Path) -> str:
        """Return path relative to repo root for cleaner output."""
        try:
            return str(Path(abs_path).relative_to(self.repo_path))
        except ValueError:
            return str(abs_path)
