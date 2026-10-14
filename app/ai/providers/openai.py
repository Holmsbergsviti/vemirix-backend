"""
OpenAI provider implementation.

Purpose:
- Implements the LLMProvider interface using OpenAI APIs.
- Supports model profiles (fast/balanced/best).
- Uses JSON mode for structured outputs.

Security:
- Never send unredacted secrets.
- Only send minimal code context required for the task.
"""
from __future__ import annotations

import json
from typing import TypeVar

from openai import AsyncOpenAI, RateLimitError
from pydantic import BaseModel
from tenacity import retry, retry_if_exception_type, stop_after_attempt, wait_exponential

from app.ai.providers.base import (
    LLMProvider,
    ToolCall,
    ToolConversation,
    ToolSpec,
    ToolTurn,
)
from app.core.config import settings
from app.core.errors import AIProviderError

T = TypeVar("T", bound=BaseModel)

_MODELS = {
    "fast": settings.openai_model_fast,
    "balanced": settings.openai_model_balanced,
    "best": settings.openai_model_best,
}


def _usage(resp) -> tuple[int, int]:
    """Token counts; some OpenAI-compatible servers leave them out."""
    usage = getattr(resp, "usage", None)
    if usage is None:
        return 0, 0
    return usage.prompt_tokens or 0, usage.completion_tokens or 0


def _strip_fences(raw: str) -> str:
    """Small local models sometimes wrap JSON in a ``` block despite being told not to."""
    text = raw.strip()
    if text.startswith("```"):
        text = text.split("\n", 1)[1] if "\n" in text else ""
        text = text.rsplit("```", 1)[0]
    return text.strip() or "{}"


class OpenAIProvider(LLMProvider):
    name = "openai"

    def __init__(self, api_key: str | None = None) -> None:
        self._client = AsyncOpenAI(api_key=api_key or settings.openai_api_key)
        self._models = _MODELS

    @retry(
        retry=retry_if_exception_type(RateLimitError),
        wait=wait_exponential(multiplier=1, min=2, max=30),
        stop=stop_after_attempt(4),
    )
    async def generate_text(
        self, system: str, prompt: str, model_profile: str = "balanced", max_tokens: int = 1024
    ) -> tuple[str, int, int]:
        model = self._models.get(model_profile, self._models["balanced"])
        try:
            resp = await self._client.chat.completions.create(
                model=model,
                messages=[
                    {"role": "system", "content": system},
                    {"role": "user", "content": prompt},
                ],
                max_tokens=max_tokens,
                temperature=0.2,
            )
            text = resp.choices[0].message.content or ""
            pt, ct = _usage(resp)
            return text, pt, ct
        except Exception as e:
            raise AIProviderError(f"OpenAI text generation failed: {e}") from e

    @retry(
        retry=retry_if_exception_type(RateLimitError),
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
        model = self._models.get(model_profile, self._models["balanced"])
        schema_hint = json.dumps(schema.model_json_schema(), indent=2)
        full_system = (
            f"{system}\n\n"
            "Respond ONLY with valid JSON matching this schema exactly:\n"
            f"```json\n{schema_hint}\n```\n"
            "Do not include any explanation or markdown — raw JSON only."
        )
        try:
            resp = await self._client.chat.completions.create(
                model=model,
                messages=[
                    {"role": "system", "content": full_system},
                    {"role": "user", "content": prompt},
                ],
                max_tokens=max_tokens,
                temperature=0.1,
                response_format={"type": "json_object"},
            )
            raw = resp.choices[0].message.content or "{}"
            pt, ct = _usage(resp)
            parsed = schema.model_validate_json(_strip_fences(raw))
            return parsed, pt, ct
        except Exception as e:
            raise AIProviderError(f"OpenAI JSON generation failed: {e}") from e

    @retry(
        retry=retry_if_exception_type(RateLimitError),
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
        model = self._models.get(model_profile, self._models["balanced"])
        messages: list[dict] = [{"role": "system", "content": system}]
        for entry in conversation.entries:
            if isinstance(entry, str):
                messages.append({"role": "user", "content": entry})
            elif isinstance(entry, ToolTurn):
                messages.append(entry.raw)
            else:
                messages.extend(
                    {"role": "tool", "tool_call_id": r.call_id, "content": r.content}
                    for r in entry
                )
        try:
            resp = await self._client.chat.completions.create(
                model=model,
                messages=messages,
                tools=[
                    {
                        "type": "function",
                        "function": {
                            "name": t.name,
                            "description": t.description,
                            "parameters": t.input_schema,
                        },
                    }
                    for t in tools
                ],
                tool_choice="auto",
                max_tokens=max_tokens,
                temperature=0.1,
            )
        except RateLimitError:
            raise
        except Exception as e:
            raise AIProviderError(f"OpenAI tool call failed: {e}") from e

        choice = resp.choices[0]
        msg = choice.message
        calls: list[ToolCall] = []
        for tc in msg.tool_calls or []:
            try:
                args = json.loads(tc.function.arguments or "{}")
            except json.JSONDecodeError:
                args = {"_unparseable": tc.function.arguments}
            calls.append(ToolCall(id=tc.id, name=tc.function.name, arguments=args))
        raw: dict = {"role": "assistant", "content": msg.content}
        if msg.tool_calls:
            raw["tool_calls"] = [
                {
                    "id": tc.id,
                    "type": "function",
                    "function": {"name": tc.function.name, "arguments": tc.function.arguments},
                }
                for tc in msg.tool_calls
            ]
        stop = {"tool_calls": "tool_use", "length": "max_tokens", "stop": "end_turn"}.get(
            choice.finish_reason or "stop", choice.finish_reason or "end_turn"
        )
        return ToolTurn(
            text=msg.content or "",
            tool_calls=calls,
            stop_reason=stop,
            prompt_tokens=_usage(resp)[0],
            completion_tokens=_usage(resp)[1],
            raw=raw,
        )

    async def health_check(self) -> bool:
        try:
            await self._client.models.list()
            return True
        except Exception:
            return False


class OllamaProvider(OpenAIProvider):
    """
    A local model through Ollama's OpenAI-compatible API. Free to run.

    Works with any server that speaks the OpenAI chat API (vLLM, LM Studio,
    llama.cpp's server, or a hosted one) by pointing OLLAMA_BASE_URL at it.
    """

    name = "ollama"

    def __init__(self, api_key: str | None = None) -> None:
        self._client = AsyncOpenAI(
            base_url=settings.ollama_base_url,
            # The client requires a key; Ollama ignores it.
            api_key=api_key or settings.ollama_api_key or "ollama",
            timeout=settings.ollama_timeout_seconds,
            max_retries=1,
        )
        default = settings.ollama_model
        self._models = {
            "fast": settings.ollama_model_fast or default,
            "balanced": settings.ollama_model_balanced or default,
            "best": settings.ollama_model_best or default,
        }
