"""
LLM routing layer.

Purpose:
- Chooses which provider + model profile to use based on organization settings.
- Optionally applies task-based routing (e.g., best model for fix plans, cheaper model for summaries).
- Handles fallback behavior when enabled (e.g., OpenAI → Anthropic if outage).

Why it matters:
- Keeps the rest of the codebase independent of provider details.
- Central place to control cost/quality and reliability policies.

Notes:
- Org-level default is the primary control (v1).
- Keep routing deterministic and transparent (log selected provider/profile).
"""