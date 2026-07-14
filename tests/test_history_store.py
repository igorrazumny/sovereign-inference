"""Encrypted store: round-trip, cross-VM sharing, operator-blindness."""

from __future__ import annotations

import json
import os

import pytest

from sovereign_inference_gateway.history.crypto import DEK_BYTES, SealError
from sovereign_inference_gateway.history.store import (
    EMBEDDING,
    RECORD,
    FilesystemBackend,
    HistoryStore,
    InMemoryBackend,
    make_backend,
)


def test_append_get_list() -> None:
    store = HistoryStore(InMemoryBackend(), "alice", os.urandom(DEK_BYTES))
    store.append_turn("r1", "user", "first")
    store.append_turn("r2", "assistant", "second")
    assert store.get_turn("r1")["text"] == "first"
    turns = store.list_turns()
    assert [t["text"] for t in turns] == ["first", "second"]
    assert [t["record_id"] for t in turns] == ["r1", "r2"]


def test_embeddings_stored_and_read() -> None:
    store = HistoryStore(InMemoryBackend(), "alice", os.urandom(DEK_BYTES))
    store.append_turn("r1", "user", "hello", embedding=[0.1, 0.2, 0.3])
    assert store.get_embedding("r1") == [0.1, 0.2, 0.3]
    assert store.all_embeddings() == [("r1", [0.1, 0.2, 0.3])]


def test_cross_vm_sharing() -> None:
    """Two enclaves (two stores) over one shared backend; both read with the DEK."""
    backend = InMemoryBackend()
    dek = os.urandom(DEK_BYTES)
    enclave_a = HistoryStore(backend, "alice", dek)
    enclave_b = HistoryStore(backend, "alice", dek)  # a different VM, same user+DEK
    enclave_a.append_turn("r1", "user", "written on VM A")
    assert enclave_b.get_turn("r1")["text"] == "written on VM A"


def test_operator_without_dek_sees_only_ciphertext() -> None:
    """A store instance with the wrong DEK cannot read another's records."""
    backend = InMemoryBackend()
    HistoryStore(backend, "alice", os.urandom(DEK_BYTES)).append_turn("r1", "user", "secret")
    operator = HistoryStore(backend, "alice", os.urandom(DEK_BYTES))  # no real DEK
    with pytest.raises(SealError):
        operator.get_turn("r1")


def test_filesystem_backend_holds_only_ciphertext(tmp_path) -> None:
    backend = FilesystemBackend(tmp_path)
    HistoryStore(backend, "alice", os.urandom(DEK_BYTES)).append_turn(
        "r1", "user", "TOP SECRET MESSAGE", embedding=[1.0, 2.0]
    )
    # The record + embedding files exist...
    files = list(tmp_path.rglob("*.json"))
    assert len(files) == 2
    # ...and none of them contains the plaintext.
    for f in files:
        raw = f.read_text()
        assert "TOP SECRET MESSAGE" not in raw
        blob = json.loads(raw)
        assert set(blob) == {"ciphertext", "nonce", "aad"}


def test_filesystem_rejects_traversal(tmp_path) -> None:
    backend = FilesystemBackend(tmp_path)
    with pytest.raises(ValueError):
        backend.put("../escape", "r1", RECORD, {"ciphertext": "", "nonce": "", "aad": ""})


def test_make_backend_selects(tmp_path) -> None:
    assert isinstance(make_backend("memory", ""), InMemoryBackend)
    assert isinstance(make_backend("filesystem", str(tmp_path)), FilesystemBackend)
    with pytest.raises(ValueError):
        make_backend("s3", "")


def test_kinds_are_distinct() -> None:
    assert RECORD != EMBEDDING
