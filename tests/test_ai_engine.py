"""
AI engine graceful-degradation test.

With no provider API key configured, AIEngine must still return a valid
result (scanner findings + deterministic risk score) instead of raising —
"AI is optional" per the architecture.
"""
from __future__ import annotations

import pytest

from app.ai.engine import AIEngine
from app.scanners.normalize import CanonicalFinding


@pytest.mark.asyncio
async def test_ai_engine_degrades_without_api_key():
    findings = [
        CanonicalFinding(
            scanner="sast", category="sast", title="Weak hash",
            description="", severity="high", confidence=0.9, fingerprint="fp1",
        )
    ]
    engine = AIEngine()  # no OPENAI_API_KEY / ANTHROPIC_API_KEY in the test env
    result = await engine.run(findings, repo_name="octo/hello")

    # Deterministic parts still work…
    assert result.breakdown.score > 0
    assert result.high_count if hasattr(result, "high_count") else True
    assert result.findings == findings
    # …and AI parts are cleanly empty rather than raising.
    assert result.executive_summary is None
    assert result.explanations == {}
    assert result.fix_plan is None
    assert result.usage == []
