"""
OpenAI provider implementation.

Purpose:
- Implements the LLMProvider interface using OpenAI APIs.
- Supports Vemirix-managed keys (VMK) and model profiles (fast/balanced/best).

Responsibilities:
- Build request payloads
- Handle retries/rate limits gracefully
- Parse model output
- Enforce structured JSON mode when required

Security:
- Never send unredacted secrets.
- Only send minimal code context required for the task.
"""