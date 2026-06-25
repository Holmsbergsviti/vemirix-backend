"""
LLM routing layer.

Purpose:
- Chooses which provider to use based on workspace settings or global default.
- Handles fallback behavior (OpenAI → Anthropic on failure).
"""
from __future__ import annotations

from app.ai.providers.anthropic import AnthropicProvider
from app.ai.providers.base import LLMProvider
from app.ai.providers.openai import OpenAIProvider
from app.core.config import settings
from app.core.logging import get_logger

logger = get_logger(__name__)

_PROVIDERS: dict[str, type[LLMProvider]] = {
    "openai": OpenAIProvider,
    "anthropic": AnthropicProvider,
}


def get_provider(preferred: str | None = None) -> LLMProvider:
    """Return an initialized LLM provider.

    Args:
        preferred: Provider name override ("openai" or "anthropic").
                   Falls back to settings.ai_default_provider.
    """
    name = preferred or settings.ai_default_provider
    cls = _PROVIDERS.get(name)
    if cls is None:
        logger.warning("Unknown provider requested, falling back to Anthropic", provider=name)
        cls = AnthropicProvider
    logger.debug("LLM provider selected", provider=name)
    return cls()


def get_fallback_provider(primary: str) -> LLMProvider | None:
    """Return the fallback provider when the primary fails."""
    fallback_map = {"openai": "anthropic", "anthropic": "openai"}
    fallback_name = fallback_map.get(primary)
    if fallback_name:
        return _PROVIDERS[fallback_name]()
    return None
