"""Model registry — pinned, version-locked model definitions.

Every model a caller can select is defined here with an explicit, pinned
version string. Nothing resolves to "latest": in a regulated setting a model
that silently changes underneath a validated process is a compliance problem,
so the registry is the single place versions are declared and the only thing
callers name.

The entries below are illustrative open-weight models. Point the provider
(see :mod:`providers`) at whatever OpenAI-compatible endpoint actually serves
them — a self-hosted vLLM/TGI cluster, or any compatible gateway.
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
    #: Provider key (see :data:`providers.PROVIDERS`).
    provider: str
    #: Rough context window, informational.
    context_tokens: int


# Illustrative open-weight registry. Replace the ids with the exact builds your
# cluster serves; keep them pinned.
MODELS: dict[str, ModelEntry] = {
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

#: The default debate panel: distinct open-weight models that cross-check each
#: other. The moderator synthesizes their final positions.
DEFAULT_PANEL: list[str] = ["oss-large", "oss-reasoning", "oss-mixture"]
DEFAULT_MODERATOR: str = "oss-frontier"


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
