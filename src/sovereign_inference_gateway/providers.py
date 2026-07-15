"""Provider adapters — multi-backend, env-configured.

Supports:

* **openai_compatible** — any ``/v1/chat/completions`` endpoint (vLLM, TGI,
  OpenAI, Gemini OpenAPI, xAI, Moonshot, DashScope, RedPill, …)
* **anthropic** — Anthropic Messages API over plain HTTP (no SDK dependency)
* **mock** — deterministic in-process provider for tests / offline runs

Each :class:`ModelEntry` names a provider key; :func:`provider_for` resolves
the concrete adapter from :class:`Settings` (base URL + API key env).
"""

from __future__ import annotations

import os
import time
from typing import Protocol

import httpx

from sovereign_inference_gateway.config import Settings
from sovereign_inference_gateway.registry import ModelEntry


class ProviderError(RuntimeError):
    """A model call failed after exhausting retries."""


class Provider(Protocol):
    def complete(
        self, entry: ModelEntry, system_prompt: str, user_prompt: str, max_tokens: int
    ) -> str:
        """Return the completion text for one model call. Raises on failure."""
        ...


def _retry_post(
    url: str,
    *,
    headers: dict[str, str],
    payload: dict,
    timeout_s: float,
    retries: int,
    backoff_s: float,
    model_id: str,
) -> dict:
    attempts = retries + 1
    last_exc: Exception | None = None
    for attempt in range(attempts):
        try:
            resp = httpx.post(url, json=payload, headers=headers, timeout=timeout_s)
            if resp.status_code >= 500:
                raise httpx.HTTPStatusError(
                    f"upstream {resp.status_code}", request=resp.request, response=resp
                )
            resp.raise_for_status()
            return resp.json()
        except (httpx.TransportError, httpx.HTTPStatusError) as exc:
            if isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code < 500:
                body = (exc.response.text or "")[:300]
                raise ProviderError(
                    f"{model_id}: upstream {exc.response.status_code}: {body}"
                ) from exc
            last_exc = exc
            if attempt + 1 < attempts:
                time.sleep(backoff_s * (2**attempt))
    raise ProviderError(f"{model_id}: exhausted retries: {last_exc}")


class OpenAICompatibleProvider:
    """Talks to any OpenAI-compatible ``/v1/chat/completions`` endpoint."""

    def __init__(
        self,
        *,
        base_url: str,
        api_key: str | None,
        settings: Settings,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._settings = settings

    def complete(
        self, entry: ModelEntry, system_prompt: str, user_prompt: str, max_tokens: int
    ) -> str:
        url = self._base_url + "/v1/chat/completions"
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        payload = {
            "model": entry.model_id,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "max_tokens": max_tokens,
        }
        data = _retry_post(
            url,
            headers=headers,
            payload=payload,
            timeout_s=self._settings.request_timeout_s,
            retries=self._settings.provider_retries,
            backoff_s=self._settings.provider_backoff_s,
            model_id=entry.model_id,
        )
        return _extract_openai_content(data, entry.model_id)


class AnthropicProvider:
    """Anthropic Messages API (https://api.anthropic.com/v1/messages)."""

    def __init__(self, *, api_key: str, settings: Settings, base_url: str | None = None) -> None:
        self._api_key = api_key
        self._settings = settings
        self._base_url = (base_url or "https://api.anthropic.com").rstrip("/")

    def complete(
        self, entry: ModelEntry, system_prompt: str, user_prompt: str, max_tokens: int
    ) -> str:
        url = self._base_url + "/v1/messages"
        headers = {
            "Content-Type": "application/json",
            "x-api-key": self._api_key,
            "anthropic-version": "2023-06-01",
        }
        payload = {
            "model": entry.model_id,
            "max_tokens": max_tokens,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_prompt}],
        }
        data = _retry_post(
            url,
            headers=headers,
            payload=payload,
            timeout_s=self._settings.request_timeout_s,
            retries=self._settings.provider_retries,
            backoff_s=self._settings.provider_backoff_s,
            model_id=entry.model_id,
        )
        blocks = data.get("content") or []
        texts = [b.get("text", "") for b in blocks if isinstance(b, dict) and b.get("type") == "text"]
        text = "".join(texts).strip()
        if not text:
            raise ProviderError(f"anthropic returned empty content for {entry.model_id}")
        return text


class MockProvider:
    """Deterministic in-process provider for local development and tests."""

    def complete(
        self, entry: ModelEntry, system_prompt: str, user_prompt: str, max_tokens: int
    ) -> str:
        head = user_prompt.strip().splitlines()[0] if user_prompt.strip() else ""
        return f"[{entry.canonical}] {head[:200]}".rstrip()


def _extract_openai_content(data: dict, model_id: str) -> str:
    choices = data.get("choices") or []
    if not choices:
        raise ProviderError(f"provider returned no choices for {model_id}")
    content = (choices[0].get("message") or {}).get("content")
    if not content:
        raise ProviderError(f"provider returned empty content for {model_id}")
    return content


def _env_secret(name: str | None) -> str | None:
    if not name:
        return None
    val = os.environ.get(name)
    return val if val else None


def provider_for(entry: ModelEntry, settings: Settings) -> Provider:
    """Resolve the provider for a model entry, honoring the mock override."""
    if settings.use_mock_provider:
        return MockProvider()

    key = entry.provider

    if key == "mock":
        return MockProvider()

    if key == "anthropic":
        api_key = _env_secret(settings.anthropic_api_key_env)
        if not api_key:
            raise ProviderError(
                f"{settings.anthropic_api_key_env} is not set (required for provider 'anthropic')"
            )
        return AnthropicProvider(
            api_key=api_key,
            settings=settings,
            base_url=settings.anthropic_base_url,
        )

    # Named OpenAI-compatible backends
    backends: dict[str, tuple[str | None, str | None]] = {
        "openai_compatible": (settings.model_base_url, settings.model_api_key_env),
        "openai": (settings.openai_base_url, settings.openai_api_key_env),
        "gemini": (settings.gemini_base_url, settings.gemini_api_key_env),
        "xai": (settings.xai_base_url, settings.xai_api_key_env),
        "moonshot": (settings.moonshot_base_url, settings.moonshot_api_key_env),
        "dashscope": (settings.dashscope_base_url, settings.dashscope_api_key_env),
        "redpill": (settings.redpill_base_url, settings.redpill_api_key_env),
    }
    if key not in backends:
        raise KeyError(f"no provider registered for '{key}'")

    base_url, key_env = backends[key]
    if not base_url:
        # Fall back to the generic model_base_url for openai_compatible only
        # was already none; for named providers require their base.
        if key == "openai_compatible":
            raise ProviderError(
                "SOVEREIGN_MODEL_BASE_URL is not set — point it at the "
                "OpenAI-compatible endpoint serving the registered models "
                "(or set SOVEREIGN_USE_MOCK_PROVIDER=true for local runs)"
            )
        raise ProviderError(f"base URL for provider '{key}' is not configured")

    api_key = _env_secret(key_env)
    # Also accept the generic key when using openai_compatible
    if api_key is None and key == "openai_compatible" and settings.model_api_key is not None:
        api_key = settings.model_api_key.get_secret_value()

    return OpenAICompatibleProvider(base_url=base_url, api_key=api_key, settings=settings)
