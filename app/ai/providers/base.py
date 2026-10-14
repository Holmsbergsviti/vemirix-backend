"""
Base interface for LLM providers.

Purpose:
- Defines the contract all providers must implement so the rest of the app is provider-agnostic.
- Ensures we can support multiple models/providers without changing core logic.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, TypeVar

from pydantic import BaseModel

T = TypeVar("T", bound=BaseModel)


@dataclass(frozen=True)
class ToolSpec:
    """A tool the model may call: a name, what it is for, and a JSON Schema for its input."""
    name: str
    description: str
    input_schema: dict[str, Any]


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]


@dataclass
class ToolTurn:
    """
    One model turn in a tool-use conversation, in a provider-neutral shape.

    `raw` is the provider's own assistant message. It goes back into the
    conversation unchanged: Claude's thinking blocks are only valid when they
    are returned exactly as they were produced.
    """
    text: str
    tool_calls: list[ToolCall]
    stop_reason: str
    prompt_tokens: int
    completion_tokens: int
    raw: Any = None


@dataclass
class ToolResult:
    call_id: str
    content: str
    is_error: bool = False


@dataclass
class ToolConversation:
    """
    The running transcript of a tool-use loop.

    Entries are a user string, a ToolTurn, or a list of ToolResult. Each
    provider translates them into its own message format on every call, so the
    agent loop never touches provider-specific shapes.
    """
    entries: list[Any] = field(default_factory=list)

    def user(self, text: str) -> None:
        self.entries.append(text)

    def assistant(self, turn: ToolTurn) -> None:
        self.entries.append(turn)

    def results(self, results: list[ToolResult]) -> None:
        self.entries.append(results)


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

    async def chat_with_tools(
        self,
        system: str,
        conversation: ToolConversation,
        tools: list[ToolSpec],
        model_profile: str = "balanced",
        max_tokens: int = 16000,
    ) -> ToolTurn:
        """One turn of a tool-use conversation. The caller runs the tools and loops."""
        raise NotImplementedError(f"{self.name} does not support tool use")

    @abstractmethod
    async def health_check(self) -> bool:
        """Returns True if the provider is reachable and the API key is valid."""
        ...
