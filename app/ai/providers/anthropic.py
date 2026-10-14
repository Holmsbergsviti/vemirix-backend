"""
Anthropic provider implementation.

Purpose:
- Implements the LLMProvider interface using Anthropic Claude APIs.
- Supports model profiles (fast/balanced/best).

Security:
- Never send unredacted secrets.
"""
from __future__ import annotations

import json
from typing import TypeVar

import anthropic as anthropic_sdk
from pydantic import BaseModel
from tenacity import retry, retry_if_exception_type, stop_after_attempt, wait_exponential

from app.ai.providers.base import (
    LLMProvider,
    ToolCall,
    ToolConversation,
    ToolResult,
    ToolSpec,
    ToolTurn,
)
from app.core.config import settings
from app.core.errors import AIProviderError

T = TypeVar("T", bound=BaseModel)

_MODELS = {
    "fast": settings.anthropic_model_fast,
    "balanced": settings.anthropic_model_balanced,
    "best": settings.anthropic_model_best,
}

# Current Claude models think before answering, and thinking tokens count
# against max_tokens. These tasks are short explanations and fix plans, so keep
# thinking shallow or the budget is spent before any answer is written.
_EFFORT = {"fast": "low", "balanced": "low", "best": "medium"}


# The triage agent reads code and decides across many turns; low effort makes
# it skim. Medium is the level the loop was written against.
_TOOL_EFFORT = "medium"

# A security tool reads vulnerable code by design, which a safety classifier can
# mistake for an attack. On a decline the API re-runs the turn on a model it
# picks for that category instead of stopping the triage.
_FALLBACK_BETA = "server-side-fallback-2026-07-01"


def _messages_of(conversation: ToolConversation) -> list[dict]:
    messages: list[dict] = []
    for entry in conversation.entries:
        if isinstance(entry, str):
            messages.append({"role": "user", "content": entry})
        elif isinstance(entry, ToolTurn):
            # Returned exactly as received, thinking blocks included.
            messages.append({"role": "assistant", "content": entry.raw})
        else:
            results: list[ToolResult] = entry
            messages.append({
                "role": "user",
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": r.call_id,
                        "content": r.content,
                        "is_error": r.is_error,
                    }
                    for r in results
                ],
            })
    return messages


def _text_of(resp: anthropic_sdk.types.Message) -> str:
    # The first block may be a thinking block, so content[0].text is not safe.
    return "".join(b.text for b in resp.content if b.type == "text")


class AnthropicProvider(LLMProvider):
    name = "anthropic"

    def __init__(self, api_key: str | None = None) -> None:
        self._client = anthropic_sdk.AsyncAnthropic(
            api_key=api_key or settings.anthropic_api_key
        )

    @retry(
        retry=retry_if_exception_type(anthropic_sdk.RateLimitError),
        wait=wait_exponential(multiplier=1, min=2, max=30),
        stop=stop_after_attempt(4),
    )
    async def generate_text(
        self, system: str, prompt: str, model_profile: str = "balanced", max_tokens: int = 1024
    ) -> tuple[str, int, int]:
        model = _MODELS.get(model_profile, _MODELS["balanced"])
        effort = _EFFORT.get(model_profile, _EFFORT["balanced"])
        try:
            resp = await self._client.messages.create(
                model=model,
                system=system,
                messages=[{"role": "user", "content": prompt}],
                max_tokens=max_tokens,
                output_config={"effort": effort},
            )
            text = _text_of(resp)
            return text, resp.usage.input_tokens, resp.usage.output_tokens
        except Exception as e:
            raise AIProviderError(f"Anthropic text generation failed: {e}") from e

    @retry(
        retry=retry_if_exception_type(anthropic_sdk.RateLimitError),
        wait=wait_exponential(multiplier=1, min=2, max=30),
        stop=stop_after_attempt(4),
    )
    async def generate_json(
        self,
        system: str,
        prompt: str,
        schema: type[T],
        model_profile: str = "balanced",
        max_tokens: int = 2048,
    ) -> tuple[T, int, int]:
        model = _MODELS.get(model_profile, _MODELS["balanced"])
        effort = _EFFORT.get(model_profile, _EFFORT["balanced"])
        schema_hint = json.dumps(schema.model_json_schema(), indent=2)
        full_system = (
            f"{system}\n\n"
            "Respond ONLY with valid JSON matching this schema exactly:\n"
            f"```json\n{schema_hint}\n```\n"
            "Raw JSON only — no markdown, no explanation."
        )
        try:
            resp = await self._client.messages.create(
                model=model,
                system=full_system,
                messages=[{"role": "user", "content": prompt}],
                max_tokens=max_tokens,
                output_config={"effort": effort},
            )
            raw = _text_of(resp) or "{}"
            # Strip markdown fences if present
            if raw.startswith("```"):
                raw = raw.split("```")[1]
                if raw.startswith("json"):
                    raw = raw[4:]
            parsed = schema.model_validate_json(raw.strip())
            return parsed, resp.usage.input_tokens, resp.usage.output_tokens
        except Exception as e:
            raise AIProviderError(f"Anthropic JSON generation failed: {e}") from e

    @retry(
        retry=retry_if_exception_type(anthropic_sdk.RateLimitError),
        wait=wait_exponential(multiplier=1, min=2, max=30),
        stop=stop_after_attempt(4),
    )
    async def chat_with_tools(
        self,
        system: str,
        conversation: ToolConversation,
        tools: list[ToolSpec],
        model_profile: str = "balanced",
        max_tokens: int = 16000,
    ) -> ToolTurn:
        model = _MODELS.get(model_profile, _MODELS["balanced"])
        try:
            resp = await self._client.beta.messages.create(
                model=model,
                system=system,
                tools=[
                    {"name": t.name, "description": t.description, "input_schema": t.input_schema}
                    for t in tools
                ],
                tool_choice={"type": "auto"},
                messages=_messages_of(conversation),
                max_tokens=max_tokens,
                output_config={"effort": _TOOL_EFFORT},
                # The transcript only ever grows, so caching up to its last
                # block makes each turn pay full price for the new part only.
                cache_control={"type": "ephemeral"},
                betas=[_FALLBACK_BETA],
                fallbacks="default",
            )
        except anthropic_sdk.RateLimitError:
            raise
        except Exception as e:
            raise AIProviderError(f"Anthropic tool call failed: {e}") from e

        calls = [
            ToolCall(id=b.id, name=b.name, arguments=dict(b.input or {}))
            for b in resp.content if b.type == "tool_use"
        ]
        return ToolTurn(
            text=_text_of(resp),
            tool_calls=calls,
            stop_reason=resp.stop_reason or "end_turn",
            prompt_tokens=resp.usage.input_tokens
            + (resp.usage.cache_read_input_tokens or 0)
            + (resp.usage.cache_creation_input_tokens or 0),
            completion_tokens=resp.usage.output_tokens,
            raw=resp.content,
        )

    async def health_check(self) -> bool:
        try:
            await self._client.models.list()
            return True
        except Exception:
            return False
