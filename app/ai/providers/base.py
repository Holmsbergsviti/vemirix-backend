"""
Base interface for LLM providers.

Purpose:
- Defines the contract all providers must implement so the rest of the app is provider-agnostic.
- Ensures we can support multiple models/providers without changing core logic.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, TypeVar

from pydantic import BaseModel

T = TypeVar("T", bound=BaseModel)


class LLMProvider(ABC):
    """Abstract base class for all LLM provider implementations."""

    name: str = "base"

    @abstractmethod
    async def generate_text(
        self,
        system: str,
        prompt: str,
        model_profile: str = "balanced",
        max_tokens: int = 1024,
    ) -> tuple[str, int, int]:
        """Generate free-form text.

        Returns:
            (text, prompt_tokens, completion_tokens)
        """
        ...

    @abstractmethod
    async def generate_json(
        self,
        system: str,
        prompt: str,
        schema: type[T],
        model_profile: str = "balanced",
        max_tokens: int = 2048,
    ) -> tuple[T, int, int]:
        """Generate structured JSON validated against a Pydantic schema.

        Returns:
            (parsed_model_instance, prompt_tokens, completion_tokens)

        Raises:
            AIProviderError on persistent parse failures.
        """
        ...

    @abstractmethod
    async def health_check(self) -> bool:
        """Returns True if the provider is reachable and the API key is valid."""
        ...
