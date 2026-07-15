from __future__ import annotations

from fastapi.testclient import TestClient
from pydantic import SecretStr

from sovereign_inference_gateway.app import create_app
from sovereign_inference_gateway.config import Settings


def test_open_when_no_api_key():
    app = create_app(Settings(use_mock_provider=True, api_key=None))
    client = TestClient(app)
    r = client.get("/health")
    assert r.status_code == 200
    r = client.post(
        "/v1/inference",
        json={"prompt": "hi", "mode": "single", "model": "oss-large"},
    )
    assert r.status_code == 200


def test_api_key_required_on_inference():
    app = create_app(
        Settings(use_mock_provider=True, api_key=SecretStr("secret-key"))
    )
    client = TestClient(app)
    r = client.post(
        "/v1/inference",
        json={"prompt": "hi", "mode": "single", "model": "oss-large"},
    )
    assert r.status_code == 401

    r = client.post(
        "/v1/inference",
        headers={"Authorization": "Bearer secret-key"},
        json={"prompt": "hi", "mode": "single", "model": "oss-large"},
    )
    assert r.status_code == 200


def test_attestation_stays_public_with_api_key():
    app = create_app(
        Settings(use_mock_provider=True, api_key=SecretStr("secret-key"))
    )
    client = TestClient(app)
    # Without SNP hardware this returns 503 — but not 401
    r = client.get("/v1/attestation", params={"nonce": "abcd1234"})
    assert r.status_code in (200, 503)


def test_models_and_debate_defaults():
    app = create_app(Settings(use_mock_provider=True))
    client = TestClient(app)
    r = client.get("/v1/models")
    assert r.status_code == 200
    assert any(m["canonical"] == "anthropic-opus" for m in r.json()["models"])
    r = client.get("/v1/debate/defaults")
    assert r.status_code == 200
    assert "analysis" in r.json()["styles"]
