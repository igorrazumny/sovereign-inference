"""Model registry — pinned, version-locked model definitions.

Every model a caller can select is defined here with an explicit, pinned
version string. Nothing resolves to "latest": in a regulated setting a model
that silently changes underneath a validated process is a compliance problem.

Two families ship in this reference:

* **Frontier / multi-provider seats** (``anthropic-opus``, ``openai-gpt``, …)
  — real commercial APIs via env-configured providers. Use these to run a
  production-shaped debate panel with keys you supply.
* **Open-weight seats** (``oss-*``) — illustrative pinned ids for a
  self-hosted OpenAI-compatible cluster (vLLM / TGI). Point
  ``SOVEREIGN_MODEL_BASE_URL`` at your cluster.

Replace any ``model_id`` with the exact build you serve; keep them pinned.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ModelEntry:
    #: Canonical, version-free name the caller selects (stable across upgrades).
    canonical: str
    #: The exact, pinned model id sent to the provider. Never "latest".
    model_id: str
    #: Human-facing label.
    display_name: str
    #: Provider key (see :mod:`providers`).
    provider: str
    #: Rough context window, informational.
    context_tokens: int


MODELS: dict[str, ModelEntry] = {
    # --- Frontier / multi-provider (keys via env) ---
    "anthropic-opus": ModelEntry(
        canonical="anthropic-opus",
        model_id="claude-opus-4-20250514",
        display_name="Claude Opus",
        provider="anthropic",
        context_tokens=200000,
    ),
    "openai-gpt": ModelEntry(
        canonical="openai-gpt",
        model_id="gpt-4.1",
        display_name="OpenAI GPT",
        provider="openai",
        context_tokens=128000,
    ),
    "google-gemini": ModelEntry(
        canonical="google-gemini",
        model_id="gemini-2.5-pro",
        display_name="Google Gemini",
        provider="gemini",
        context_tokens=1000000,
    ),
    "xai-grok": ModelEntry(
        canonical="xai-grok",
        model_id="grok-3",
        display_name="xAI Grok",
        provider="xai",
        context_tokens=131072,
    ),
    "alibaba-qwen": ModelEntry(
        canonical="alibaba-qwen",
        model_id="qwen-max",
        display_name="Alibaba Qwen",
        provider="dashscope",
        context_tokens=131072,
    ),
    "moonshot-kimi": ModelEntry(
        canonical="moonshot-kimi",
        model_id="kimi-k2.5",
        display_name="Moonshot Kimi",
        provider="moonshot",
        context_tokens=131072,
    ),
    # --- Open-weight / self-hosted (SOVEREIGN_MODEL_BASE_URL) ---
    "oss-large": ModelEntry(
        canonical="oss-large",
        model_id="llama-3.3-70b-instruct",
        display_name="Llama 3.3 70B Instruct",
        provider="openai_compatible",
        context_tokens=131072,
    ),
    "oss-reasoning": ModelEntry(
        canonical="oss-reasoning",
        model_id="qwen2.5-72b-instruct",
        display_name="Qwen2.5 72B Instruct",
        provider="openai_compatible",
        context_tokens=131072,
    ),
    "oss-mixture": ModelEntry(
        canonical="oss-mixture",
        model_id="mixtral-8x22b-instruct-v0.1",
        display_name="Mixtral 8x22B Instruct",
        provider="openai_compatible",
        context_tokens=65536,
    ),
    "oss-frontier": ModelEntry(
        canonical="oss-frontier",
        model_id="deepseek-v3-0324",
        display_name="DeepSeek V3",
        provider="openai_compatible",
        context_tokens=131072,
    ),
}

#: Default debate panel: three open-weight seats (works with mock or one cluster URL).
DEFAULT_PANEL: list[str] = ["oss-large", "oss-reasoning", "oss-mixture"]
DEFAULT_MODERATOR: str = "oss-frontier"

#: Production-shaped multi-provider panel (requires the corresponding API keys).
FRONTIER_PANEL: list[str] = ["anthropic-opus", "openai-gpt", "google-gemini"]
FRONTIER_MODERATOR: str = "xai-grok"


def resolve(canonical: str) -> ModelEntry:
    """Resolve a canonical name to its pinned entry.

    Fails loudly on an unknown name rather than substituting a default — a
    silently-swapped model is exactly what the registry exists to prevent.
    """
    entry = MODELS.get(canonical)
    if entry is None:
        known = ", ".join(sorted(MODELS))
        raise KeyError(f"unknown model '{canonical}'; registered: {known}")
    return entry


def list_models() -> list[dict]:
    """Public catalog for GET /v1/models."""
    return [
        {
            "canonical": e.canonical,
            "model_id": e.model_id,
            "display_name": e.display_name,
            "provider": e.provider,
            "context_tokens": e.context_tokens,
        }
        for e in MODELS.values()
    ]
