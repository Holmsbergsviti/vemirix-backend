"""
Base interface for LLM providers.

Purpose:
- Defines the contract all providers must implement so the rest of the app is provider-agnostic.
- Ensures we can support multiple models/providers without changing core logic.

Typical methods:
- generate_text(...)
- generate_json(...): returns validated structured output (Pydantic)
- health_check(...) (optional)

Design rules:
- Providers should NOT contain business logic (prioritization, scoring, etc.).
- Providers only handle API calls + retries + response parsing.
"""