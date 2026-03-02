"""
Shared utilities for AI tasks.

Purpose:
- Holds shared prompt components, formatting helpers, and safety rules used across tasks.
- Central place for:
  - redaction/masking rules (never leak secrets)
  - context window limits
  - common system instructions/style guide
  - JSON schema helpers for structured outputs

Why it matters:
- Keeps task prompts consistent and reduces duplication.
- Makes it easy to update global AI behavior without touching each task file.
"""