from __future__ import annotations

import httpx
import pytest
import respx

from sovereign_inference_gateway.config import Settings
from sovereign_inference_gateway.providers import (
    MockProvider,
    OpenAICompatibleProvider,
    ProviderError,
    provider_for,
)
from sovereign_inference_gateway.registry import resolve

ENTRY = resolve("oss-large")
URL = "https://serving.internal/v1/chat/completions"


def _settings(**kw) -> Settings:
    base = {"model_base_url": "https://serving.internal", "provider_backoff_s": 0.0}
    base.update(kw)
    return Settings(**base)


def _provider(settings: Settings | None = None) -> OpenAICompatibleProvider:
    s = settings or _settings()
    return OpenAICompatibleProvider(
        base_url=s.model_base_url or "https://serving.internal",
        api_key=None,
        settings=s,
    )


def _completion(text: str) -> dict:
    return {"choices": [{"message": {"content": text}}]}


@respx.mock
def test_openai_provider_happy_path():
    route = respx.post(URL).mock(return_value=httpx.Response(200, json=_completion("hi")))
    out = _provider().complete(ENTRY, "sys", "user", 128)
    assert out == "hi"
    sent = route.calls.last.request
    body = sent.content.decode()
    assert '"model":"llama-3.3-70b-instruct"' in body.replace(" ", "")


@respx.mock
def test_openai_provider_retries_5xx_then_succeeds():
    route = respx.post(URL).mock(
        side_effect=[
            httpx.Response(503, text="unavailable"),
            httpx.Response(200, json=_completion("recovered")),
        ]
    )
    out = _provider(_settings(provider_retries=2)).complete(ENTRY, "s", "u", 16)
    assert out == "recovered"
    assert route.call_count == 2


@respx.mock
def test_openai_provider_does_not_retry_4xx():
    route = respx.post(URL).mock(return_value=httpx.Response(400, text="bad request"))
    with pytest.raises(ProviderError, match="400"):
        _provider(_settings(provider_retries=3)).complete(ENTRY, "s", "u", 16)
    assert route.call_count == 1


@respx.mock
def test_openai_provider_empty_content_raises():
    respx.post(URL).mock(return_value=httpx.Response(200, json={"choices": []}))
    with pytest.raises(ProviderError, match="no choices"):
        _provider().complete(ENTRY, "s", "u", 16)


def test_openai_provider_requires_base_url():
    with pytest.raises(ProviderError, match="MODEL_BASE_URL"):
        provider_for(ENTRY, Settings(use_mock_provider=False, model_base_url=None))


def test_mock_provider_is_deterministic():
    p = MockProvider()
    a = p.complete(ENTRY, "s", "hello world", 16)
    b = p.complete(ENTRY, "s", "hello world", 16)
    assert a == b
    assert a.startswith("[oss-large]")


def test_provider_for_honors_mock_override():
    assert isinstance(provider_for(ENTRY, Settings(use_mock_provider=True)), MockProvider)
    assert isinstance(
        provider_for(ENTRY, Settings(model_base_url="https://x")), OpenAICompatibleProvider
    )
