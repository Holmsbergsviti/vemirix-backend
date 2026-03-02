"""
Shared schemas and validation helpers for provider outputs.

Purpose:
- Defines Pydantic models for common AI task outputs (JSON shapes).
- Validates model responses and triggers controlled retries when invalid.
- Enforces strict "JSON-only" outputs for structured tasks.

Why it matters:
- Prevents hallucinated formats from breaking your pipeline.
- Makes AI output reliable enough for production security reporting.
"""