"""
The free local-model provider (Ollama, or any OpenAI-compatible server).

The OpenAI client does the talking, so what is tested here is the part that
is ours: where it points, which model each profile gets, that it never falls
back to a paid API, and that the small quirks of local servers are absorbed.
"""
from __future__ import annotations

from types import SimpleNamespace

from app.ai.providers import openai as openai_provider
from app.ai.providers.router import get_fallback_provider, get_provider


def test_ollama_is_selectable_and_points_at_the_configured_server(monkeypatch):
    monkeypatch.setattr(openai_provider.settings, "ollama_base_url", "http://gpu-box:11434/v1")
    monkeypatch.setattr(openai_provider.settings, "ollama_model", "qwen3:8b")
    monkeypatch.setattr(openai_provider.settings, "ollama_model_best", "qwen3:32b")

    provider = get_provider("ollama")

    assert provider.name == "ollama"
    assert str(provider._client.base_url).startswith("http://gpu-box:11434/v1")
    assert provider._models == {"fast": "qwen3:8b", "balanced": "qwen3:8b", "best": "qwen3:32b"}


def test_a_local_model_never_falls_back_to_a_paid_api():
    assert get_fallback_provider("ollama") is None


def test_missing_usage_counts_as_zero():
    assert openai_provider._usage(SimpleNamespace(usage=None)) == (0, 0)
    usage = SimpleNamespace(prompt_tokens=12, completion_tokens=None)
    assert openai_provider._usage(SimpleNamespace(usage=usage)) == (12, 0)


def test_json_wrapped_in_a_code_fence_is_unwrapped():
    assert openai_provider._strip_fences('```json\n{"a": 1}\n```') == '{"a": 1}'
    assert openai_provider._strip_fences('{"a": 1}') == '{"a": 1}'
    assert openai_provider._strip_fences("") == "{}"
