"""
Anthropic provider implementation.

Purpose:
- Implements the LLMProvider interface using Anthropic APIs.
- Supports Vemirix-managed keys (VMK) and model profiles (fast/balanced/best).

Responsibilities:
- Build requests in Anthropic format
- Handle retries/rate limits
- Parse responses
- Support structured output workflows (JSON validation on our side)

Security:
- Never send unredacted secrets.
- Only send minimal context required for the task.
"""