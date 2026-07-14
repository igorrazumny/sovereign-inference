"""Shared fixtures.

The gateway is exercised end-to-end with the in-process mock provider, so the
suite needs no network and no model endpoint.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from sovereign_inference_gateway.app import create_app
from sovereign_inference_gateway.config import Settings


@pytest.fixture
def settings() -> Settings:
    return Settings(use_mock_provider=True, log_level="WARNING")


@pytest.fixture
def client(settings: Settings) -> TestClient:
    return TestClient(create_app(settings))
