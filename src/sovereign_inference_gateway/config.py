"""Runtime configuration.

All operational knobs are read from the environment (prefix ``SOVEREIGN_``)
so nothing — no endpoint, no secret, no TCB floor — is baked into the image.
See ``.env.example`` for the full set.

The model *catalog* lives in :mod:`registry` (it is code, version-pinned, and
reviewed like code); this module holds the operational settings around it.
"""

from __future__ import annotations

from functools import lru_cache

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

from sovereign_inference_gateway.registry import DEFAULT_MODERATOR, DEFAULT_PANEL


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SOVEREIGN_", env_file=".env", extra="ignore"
    )

    # --- Model serving backend (the confidential model-serving tier) ---
    model_base_url: str | None = Field(
        default=None,
        description="Base URL of the OpenAI-compatible serving endpoint.",
    )
    model_api_key: SecretStr | None = Field(
        default=None, description="Bearer token for the serving endpoint, if required."
    )
    use_mock_provider: bool = Field(
        default=False,
        description="Route all model calls to the in-process deterministic mock "
        "(local development and tests; never in production).",
    )

    # --- Provider robustness ---
    request_timeout_s: float = Field(default=600.0, gt=0)
    provider_retries: int = Field(default=2, ge=0, le=8)
    provider_backoff_s: float = Field(default=0.5, ge=0)

    # --- Debate defaults ---
    default_panel: list[str] = Field(default_factory=lambda: list(DEFAULT_PANEL))
    default_moderator: str = Field(default=DEFAULT_MODERATOR)

    # --- Attestation ---
    snp_verifier_path: str = Field(default="/usr/local/bin/snp-verifier")
    snp_verifier_timeout_s: float = Field(default=30.0, gt=0)
    min_tcb_bootloader: int = Field(default=0, ge=0, le=255)
    min_tcb_tee: int = Field(default=0, ge=0, le=255)
    min_tcb_snp: int = Field(default=0, ge=0, le=255)
    min_tcb_microcode: int = Field(default=0, ge=0, le=255)
    # When set, the gateway (and Go verifier) require the SEV-SNP launch
    # measurement to equal this hex string — workload identity pinning.
    # Empty means "chip authenticity only" (legacy default; prefer pin in prod).
    expected_measurement_hex: str | None = Field(
        default=None,
        description="Optional hex-encoded SEV-SNP measurement to pin (workload identity).",
    )

    # --- Confidential history + search ---
    history_backend: str = Field(
        default="memory",
        description='Shared cross-VM store for sealed history: "memory" or "filesystem".',
    )
    history_path: str = Field(
        default="./history-store",
        description="Root directory for the filesystem history backend.",
    )
    embedder: str = Field(
        default="reference",
        description='Embedder for in-enclave search: "reference" (local, deterministic) '
        'or "openai_compatible".',
    )
    embedding_model_id: str = Field(
        default="text-embedding-reference",
        description="Embedding model id sent to an openai_compatible embedder.",
    )
    embedding_dim: int = Field(
        default=256, gt=0, description="Vector dimension (reference embedder / expected)."
    )
    session_ttl_s: float = Field(
        default=3600.0, gt=0, description="Lifetime of an in-enclave history session."
    )

    # --- Observability ---
    log_level: str = Field(default="INFO")


@lru_cache
def get_settings() -> Settings:
    """Process-wide settings, loaded once from the environment."""
    return Settings()
