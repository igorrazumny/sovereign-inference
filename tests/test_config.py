from __future__ import annotations

import pytest
from pydantic import ValidationError

from sovereign_inference_gateway.config import Settings


def test_defaults():
    s = Settings()
    assert s.use_mock_provider is False
    assert s.request_timeout_s == 600.0
    assert s.default_moderator == "oss-frontier"
    assert s.default_panel  # populated from the registry


def test_env_prefix(monkeypatch):
    monkeypatch.setenv("SOVEREIGN_USE_MOCK_PROVIDER", "true")
    monkeypatch.setenv("SOVEREIGN_MODEL_BASE_URL", "https://serving.example")
    s = Settings()
    assert s.use_mock_provider is True
    assert s.model_base_url == "https://serving.example"


def test_api_key_is_secret(monkeypatch):
    monkeypatch.setenv("SOVEREIGN_MODEL_API_KEY", "s3cr3t")
    s = Settings()
    # a SecretStr does not leak in repr; the value is only available explicitly
    assert "s3cr3t" not in repr(s)
    assert s.model_api_key is not None
    assert s.model_api_key.get_secret_value() == "s3cr3t"


def test_tcb_range_validated():
    with pytest.raises(ValidationError):
        Settings(min_tcb_snp=999)
