"""
Python static security analyzer (SAST).

Purpose:
- Finds insecure coding patterns (dangerous functions, weak configs, risky flows).
- Produces high-confidence findings with evidence and locations.
"""
from __future__ import annotations

import json
import subprocess

from app.scanners.base import RawFinding, ScannerBase

# Bandit severity/confidence → canonical mapping
_SEV_MAP = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
_CONF_MAP = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}

# Bandit test IDs → friendly category overrides
_CATEGORY_MAP: dict[str, str] = {
    "B105": "auth",   # hardcoded password string
    "B106": "auth",   # hardcoded password funcarg
    "B107": "auth",   # hardcoded password default
    "B108": "configuration",  # probable temp file
    "B201": "configuration",  # flask debug true
    "B501": "configuration",  # ssl verify disabled
    "B502": "configuration",  # ssl with bad version
    "B601": "sast",   # paramiko
    "B602": "sast",   # subprocess shell=True
    "B603": "sast",   # subprocess without shell
    "B604": "sast",   # function call with shell
    "B605": "sast",   # os.system
    "B606": "sast",   # os.popen
    "B607": "sast",   # start process with partial path
    "B608": "sast",   # SQL injection
    "B701": "sast",   # jinja2 autoescape disabled
    "B703": "sast",   # django mark_safe
}


class SASTScanner(ScannerBase):
    name = "sast"

    def scan(self) -> list[RawFinding]:
        findings: list[RawFinding] = []

        try:
            result = subprocess.run(
                [
                    "bandit",
                    "-r",
                    str(self.repo_path),
                    "-f", "json",
                    "--quiet",
                    # Skip checks that are too noisy for v1
                    "--skip", "B101,B404",
                    # Exclude tests and vendored/generated code: test fixtures
                    # (fake passwords, subprocess calls) generate almost all the
                    # false positives and drown out real findings.
                    "--exclude",
                    "*/tests/*,*/test/*,*/.venv/*,*/venv/*,*/node_modules/*,"
                    "*/.git/*,*/migrations/*,*/__pycache__/*",
                ],
                capture_output=True,
                text=True,
                timeout=120,
            )
            raw = result.stdout
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return []

        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return []

        for issue in data.get("results", []):
            test_id: str = issue.get("test_id", "")
            category = _CATEGORY_MAP.get(test_id, "sast")
            severity = _SEV_MAP.get(issue.get("issue_severity", "MEDIUM"), "medium")
            confidence = _CONF_MAP.get(issue.get("issue_confidence", "MEDIUM"), "medium")

            file_path = issue.get("filename", "")
            line = issue.get("line_number")
            code = issue.get("code", "").strip()
            test_name = issue.get("test_name", "")
            text = issue.get("issue_text", "")
            cwe = issue.get("issue_cwe", {})

            remediation = issue.get("more_info", "")
            if cwe:
                cwe_id = cwe.get("id", "")
                cwe_name = cwe.get("link", "")
                remediation = f"CWE-{cwe_id}. {remediation} See: {cwe_name}"

            findings.append(RawFinding(
                scanner=self.name,
                severity=severity,
                category=category,
                title=f"{test_name} ({test_id})",
                description=text,
                file_path=self._relative(file_path) if file_path else None,
                line_start=line,
                evidence=code[:300] if code else None,
                remediation=remediation or None,
                extra={"confidence": confidence, "test_id": test_id},
            ))

        return findings
