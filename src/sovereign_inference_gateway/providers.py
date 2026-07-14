"""Provider adapters.

A provider knows how to send a single prompt to a model and return the
completion text. The gateway is written against the small :class:`Provider`
protocol so the serving backend is pluggable: the reference ships an
OpenAI-compatible adapter (any ``/v1/chat/completions`` endpoint — vLLM, TGI
with the OpenAI router, or a compatible gateway) and a deterministic mock used
for local development and tests.

In the sovereign architecture the serving endpoint is the confidential
model-serving tier, reached over a mutually attested channel rather than a
plaintext hop. See ``docs/design-attested-links.md``; the transport here is a
plain configurable ``base_url`` so the reference runs anywhere, with the
attested-channel work called out as the design it should be wired to.
"""

from __future__ import annotations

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


class OpenAICompatibleProvider:
    """Talks to any OpenAI-compatible ``/v1/chat/completions`` endpoint.

    The endpoint and (optional) bearer token come from settings, so no URL or
    secret is baked in. Transient failures (connection errors and 5xx) are
    retried with bounded exponential backoff; a 4xx is not retried (it will not
    get better) and surfaces as a :class:`ProviderError`.
    """

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    def _endpoint(self) -> tuple[str, dict[str, str]]:
        base_url = self._settings.model_base_url
        if not base_url:
            raise ProviderError(
                "SOVEREIGN_MODEL_BASE_URL is not set — point it at the "
                "OpenAI-compatible endpoint serving the registered models "
                "(or set SOVEREIGN_USE_MOCK_PROVIDER=true for local runs)"
            )
        headers = {"Content-Type": "application/json"}
        if self._settings.model_api_key is not None:
            headers["Authorization"] = f"Bearer {self._settings.model_api_key.get_secret_value()}"
        return base_url.rstrip("/") + "/v1/chat/completions", headers

    def complete(
        self, entry: ModelEntry, system_prompt: str, user_prompt: str, max_tokens: int
    ) -> str:
        url, headers = self._endpoint()
        payload = {
            "model": entry.model_id,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "max_tokens": max_tokens,
        }

        attempts = self._settings.provider_retries + 1
        last_exc: Exception | None = None
        for attempt in range(attempts):
            try:
                resp = httpx.post(
                    url, json=payload, headers=headers, timeout=self._settings.request_timeout_s
                )
                if resp.status_code >= 500:
                    raise httpx.HTTPStatusError(
                        f"upstream {resp.status_code}", request=resp.request, response=resp
                    )
                resp.raise_for_status()
                return _extract_content(resp.json(), entry.model_id)
            except (httpx.TransportError, httpx.HTTPStatusError) as exc:
                # 4xx is a caller/config error — do not retry.
                if isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code < 500:
                    raise ProviderError(
                        f"{entry.model_id}: upstream {exc.response.status_code}"
                    ) from exc
                last_exc = exc
                if attempt + 1 < attempts:
                    time.sleep(self._settings.provider_backoff_s * (2**attempt))
        raise ProviderError(f"{entry.model_id}: exhausted retries: {last_exc}")


class MockProvider:
    """Deterministic in-process provider for local development and tests.

    Returns a stable, model-tagged echo so the gateway (and the debate engine)
    runs end-to-end with no external endpoint. Never routed to in production.
    """

    def complete(
        self, entry: ModelEntry, system_prompt: str, user_prompt: str, max_tokens: int
    ) -> str:
        head = user_prompt.strip().splitlines()[0] if user_prompt.strip() else ""
        return f"[{entry.canonical}] {head[:200]}".rstrip()


def _extract_content(data: dict, model_id: str) -> str:
    choices = data.get("choices") or []
    if not choices:
        raise ProviderError(f"provider returned no choices for {model_id}")
    content = (choices[0].get("message") or {}).get("content")
    if not content:
        raise ProviderError(f"provider returned empty content for {model_id}")
    return content


def provider_for(entry: ModelEntry, settings: Settings) -> Provider:
    """Resolve the provider for a model entry, honoring the mock override."""
    if settings.use_mock_provider:
        return MockProvider()
    if entry.provider == "openai_compatible":
        return OpenAICompatibleProvider(settings)
    raise KeyError(f"no provider registered for '{entry.provider}'")
