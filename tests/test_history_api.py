"""End-to-end history API over the TestClient.

Exercises the full sovereign flow: fetch the enclave's attested key, wrap a DEK
to it, open a session, store turns (sealed), list them (opened in-enclave), and
search — plus the 401 paths that keep an operator without a session on the
ciphertext side of the boundary.
"""

from __future__ import annotations

import base64
import os

from sovereign_inference_gateway.history.attested_channel import wrap_dek
from sovereign_inference_gateway.history.crypto import DEK_BYTES


def _open_session(client) -> tuple[str, bytes]:
    """Do the client side of the attested channel; return (token, dek)."""
    key_resp = client.get("/v1/enclave-key")
    assert key_resp.status_code == 200
    enclave_pub = base64.b64decode(key_resp.json()["public_key"])

    dek = os.urandom(DEK_BYTES)
    wrapped = wrap_dek(dek, enclave_pub)
    resp = client.post(
        "/v1/session",
        json={"user_id": "alice", "wrapped_dek": wrapped.to_dict()},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["session_token"], dek


def test_enclave_key_published(client) -> None:
    body = client.get("/v1/enclave-key").json()
    assert body["algorithm"] == "X25519"
    assert len(base64.b64decode(body["public_key"])) == 32


def test_session_store_list_search(client) -> None:
    token, _ = _open_session(client)
    headers = {"X-Session-Token": token}

    for text in [
        "confidential computing encrypts VM memory",
        "a soup recipe with basil",
        "SEV-SNP protects the guest from the host",
    ]:
        r = client.post("/v1/history", json={"role": "user", "text": text}, headers=headers)
        assert r.status_code == 200
        assert r.json()["stored"] is True

    listed = client.get("/v1/history", headers=headers).json()
    assert listed["count"] == 3
    assert {t["text"] for t in listed["turns"]} == {
        "confidential computing encrypts VM memory",
        "a soup recipe with basil",
        "SEV-SNP protects the guest from the host",
    }

    search = client.post(
        "/v1/history/search", json={"query": "encrypted memory", "k": 2}, headers=headers
    ).json()
    hit_texts = " ".join(h["text"] for h in search["hits"])
    assert "memory" in hit_texts  # the memory-related turns rank first


def test_history_requires_session(client) -> None:
    assert client.get("/v1/history").status_code == 401
    assert client.post("/v1/history", json={"role": "user", "text": "x"}).status_code == 401
    assert (
        client.get("/v1/history", headers={"X-Session-Token": "bogus"}).status_code == 401
    )
    assert (
        client.post(
            "/v1/history/search", json={"query": "x"}, headers={"X-Session-Token": "bogus"}
        ).status_code
        == 401
    )


def test_bad_wrapped_dek_rejected(client) -> None:
    """A DEK wrapped to a different key is rejected at session creation."""
    from sovereign_inference_gateway.history.attested_channel import EnclaveChannel

    other = EnclaveChannel()  # not this app's enclave
    wrapped = wrap_dek(os.urandom(DEK_BYTES), other.public_key)
    resp = client.post(
        "/v1/session", json={"user_id": "alice", "wrapped_dek": wrapped.to_dict()}
    )
    assert resp.status_code == 400


def test_two_sessions_isolated(client) -> None:
    """Different users' histories do not bleed across sessions."""
    token_a, _ = _open_session(client)
    client.post(
        "/v1/history", json={"role": "user", "text": "alice private note"},
        headers={"X-Session-Token": token_a},
    )
    # A second session for a different user id.
    key = base64.b64decode(client.get("/v1/enclave-key").json()["public_key"])
    wrapped = wrap_dek(os.urandom(DEK_BYTES), key)
    token_b = client.post(
        "/v1/session", json={"user_id": "bob", "wrapped_dek": wrapped.to_dict()}
    ).json()["session_token"]
    bob_list = client.get("/v1/history", headers={"X-Session-Token": token_b}).json()
    assert bob_list["count"] == 0
