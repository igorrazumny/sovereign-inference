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

    # --- Optional gateway API key ---
    api_key: SecretStr | None = Field(
        default=None,
        description="If set, /v1/* (except attestation) requires Bearer auth.",
    )

    # --- Generic OpenAI-compatible backend (oss-* models) ---
    model_base_url: str | None = Field(
        default=None,
        description="Base URL of the OpenAI-compatible serving endpoint for oss-* models.",
    )
    model_api_key: SecretStr | None = Field(
        default=None, description="Bearer token for model_base_url, if required."
    )
    # Env *name* for the generic key (alternative to embedding the secret in settings)
    model_api_key_env: str | None = Field(
        default="SOVEREIGN_MODEL_API_KEY",
        description="Environment variable name holding the generic model API key.",
    )
    use_mock_provider: bool = Field(
        default=False,
        description="Route all model calls to the in-process deterministic mock "
        "(local development and tests; never in production).",
    )

    # --- Named multi-provider backends (frontier seats) ---
    anthropic_base_url: str = Field(default="https://api.anthropic.com")
    anthropic_api_key_env: str = Field(default="ANTHROPIC_API_KEY")

    openai_base_url: str = Field(default="https://api.openai.com")
    openai_api_key_env: str = Field(default="OPENAI_API_KEY")

    gemini_base_url: str = Field(
        default="https://generativelanguage.googleapis.com/v1beta/openai"
    )
    gemini_api_key_env: str = Field(default="GOOGLE_API_KEY")

    xai_base_url: str = Field(default="https://api.x.ai")
    xai_api_key_env: str = Field(default="XAI_API_KEY")

    moonshot_base_url: str = Field(default="https://api.moonshot.ai")
    moonshot_api_key_env: str = Field(default="MOONSHOT_API_KEY")

    dashscope_base_url: str = Field(
        default="https://dashscope-intl.aliyuncs.com/compatible-mode"
    )
    dashscope_api_key_env: str = Field(default="DASHSCOPE_API_KEY")

    redpill_base_url: str = Field(default="https://api.redpill.ai")
    redpill_api_key_env: str = Field(default="REDPILL_API_KEY")

    # --- Provider robustness ---
    request_timeout_s: float = Field(default=600.0, gt=0)
    provider_retries: int = Field(default=2, ge=0, le=8)
    provider_backoff_s: float = Field(default=0.5, ge=0)

    # --- Debate defaults ---
    default_panel: list[str] = Field(default_factory=lambda: list(DEFAULT_PANEL))
    default_moderator: str = Field(default=DEFAULT_MODERATOR)
    default_debate_style: str = Field(default="analysis")

    # --- Attestation ---
    snp_verifier_path: str = Field(default="/usr/local/bin/snp-verifier")
    snp_verifier_timeout_s: float = Field(default=30.0, gt=0)
    min_tcb_bootloader: int = Field(default=0, ge=0, le=255)
    min_tcb_tee: int = Field(default=0, ge=0, le=255)
    min_tcb_snp: int = Field(default=0, ge=0, le=255)
    min_tcb_microcode: int = Field(default=0, ge=0, le=255)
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
        description='Embedder for in-enclave search: "reference" or "openai_compatible".',
    )
    embedding_model_id: str = Field(default="text-embedding-reference")
    embedding_dim: int = Field(default=256, gt=0)
    session_ttl_s: float = Field(default=3600.0, gt=0)

    # --- Observability ---
    log_level: str = Field(default="INFO")


@lru_cache
def get_settings() -> Settings:
    """Process-wide settings, loaded once from the environment."""
    return Settings()
