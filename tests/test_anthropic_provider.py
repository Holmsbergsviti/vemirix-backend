"""
Anthropic provider response handling.

Current Claude models return a thinking block before the answer, so the
provider must read the text blocks rather than content[0].
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest
from pydantic import BaseModel

from app.ai.providers.anthropic import AnthropicProvider


class _Plan(BaseModel):
    summary: str


def _response(*blocks):
    return SimpleNamespace(
        content=list(blocks),
        usage=SimpleNamespace(input_tokens=10, output_tokens=5),
    )


class _FakeMessages:
    def __init__(self, resp):
        self.resp = resp
        self.kwargs = None

    async def create(self, **kwargs):
        self.kwargs = kwargs
        return self.resp


def _provider(resp) -> tuple[AnthropicProvider, _FakeMessages]:
    provider = AnthropicProvider(api_key="test")
    messages = _FakeMessages(resp)
    provider._client = SimpleNamespace(messages=messages)
    return provider, messages


@pytest.mark.asyncio
async def test_generate_text_skips_thinking_block():
    provider, messages = _provider(
        _response(
            SimpleNamespace(type="thinking", thinking=""),
            SimpleNamespace(type="text", text="Rotate the key."),
        )
    )
    text, _, _ = await provider.generate_text("sys", "prompt", model_profile="fast")

    assert text == "Rotate the key."
    assert messages.kwargs["output_config"] == {"effort": "low"}


@pytest.mark.asyncio
async def test_generate_json_skips_thinking_block():
    provider, messages = _provider(
        _response(
            SimpleNamespace(type="thinking", thinking=""),
            SimpleNamespace(type="text", text='{"summary": "ok"}'),
        )
    )
    parsed, _, _ = await provider.generate_json("sys", "prompt", _Plan, model_profile="best")

    assert parsed.summary == "ok"
    assert messages.kwargs["output_config"] == {"effort": "medium"}
