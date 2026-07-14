from __future__ import annotations


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"
    assert "X-Request-ID" in r.headers


def test_inference_single(client):
    r = client.post("/v1/inference", json={"prompt": "hello", "mode": "single"})
    assert r.status_code == 200
    body = r.json()
    assert body["mode"] == "single"
    assert body["response"].startswith("[oss-large]")
    assert "elapsed_s" in body


def test_inference_single_named_model(client):
    r = client.post(
        "/v1/inference", json={"prompt": "hi", "mode": "single", "model": "oss-reasoning"}
    )
    assert r.status_code == 200
    assert r.json()["model"] == "oss-reasoning"


def test_inference_unknown_model_400(client):
    r = client.post("/v1/inference", json={"prompt": "hi", "model": "nope"})
    assert r.status_code == 400
    assert "unknown model" in r.json()["detail"]


def test_inference_bad_mode_400(client):
    r = client.post("/v1/inference", json={"prompt": "hi", "mode": "telepathy"})
    assert r.status_code == 400


def test_inference_validation_422(client):
    # revision_rounds out of range -> pydantic 422 before the handler runs
    r = client.post("/v1/inference", json={"prompt": "hi", "mode": "debate", "revision_rounds": 99})
    assert r.status_code == 422


def test_inference_debate(client):
    r = client.post(
        "/v1/inference",
        json={"prompt": "explain sovereignty", "mode": "debate", "revision_rounds": 1},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["mode"] == "debate"
    assert body["revision_rounds"] == 1
    assert len(body["positions"]) == 3


def test_health_models_reflects_traffic(client):
    client.post("/v1/inference", json={"prompt": "hi", "mode": "single", "model": "oss-large"})
    snap = client.get("/health/models").json()
    assert "oss-large" in snap["models"]
    assert snap["models"]["oss-large"]["calls"] >= 1
    assert snap["models"]["oss-large"]["success_rate"] == 1.0


def test_attestation_503_without_device(client):
    # no SEV-SNP verifier binary in the test environment -> loud 503, not a hollow ok
    r = client.get("/v1/attestation", params={"nonce": "abcd1234"})
    assert r.status_code == 503
    assert "attestation unavailable" in r.json()["detail"]


def test_attestation_short_nonce_422(client):
    r = client.get("/v1/attestation", params={"nonce": "short"})
    assert r.status_code == 422
