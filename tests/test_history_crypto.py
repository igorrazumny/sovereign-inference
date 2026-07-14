"""Envelope encryption: round-trip, tamper rejection, key binding."""

from __future__ import annotations

import os

import pytest

from sovereign_inference_gateway.history.crypto import (
    DEK_BYTES,
    SealedBlob,
    SealError,
    derive_dek,
    open_blob,
    record_aad,
    seal,
)


def test_seal_open_round_trip() -> None:
    dek = os.urandom(DEK_BYTES)
    aad = record_aad("alice", "rec1", "record")
    blob = seal(dek, b"hello world", aad)
    assert open_blob(dek, blob) == b"hello world"


def test_fresh_nonce_per_seal() -> None:
    dek = os.urandom(DEK_BYTES)
    aad = record_aad("alice", "rec1", "record")
    a = seal(dek, b"same", aad)
    b = seal(dek, b"same", aad)
    assert a.nonce != b.nonce
    assert a.ciphertext != b.ciphertext  # GCM with distinct nonces


def test_wrong_key_rejected() -> None:
    blob = seal(os.urandom(DEK_BYTES), b"secret", record_aad("alice", "rec1", "record"))
    with pytest.raises(SealError):
        open_blob(os.urandom(DEK_BYTES), blob)


def test_aad_swap_rejected() -> None:
    """A blob sealed for one record cannot be opened as another (or another user)."""
    dek = os.urandom(DEK_BYTES)
    blob = seal(dek, b"alice rec1", record_aad("alice", "rec1", "record"))
    # Same DEK, but claim it is a different record / user / kind.
    for bad in (
        record_aad("alice", "rec2", "record"),
        record_aad("bob", "rec1", "record"),
        record_aad("alice", "rec1", "embedding"),
    ):
        with pytest.raises(SealError):
            open_blob(dek, blob, expected_aad=bad)


def test_ciphertext_tamper_rejected() -> None:
    dek = os.urandom(DEK_BYTES)
    blob = seal(dek, b"tamper me", record_aad("alice", "rec1", "record"))
    flipped = bytearray(blob.ciphertext)
    flipped[0] ^= 0x01
    with pytest.raises(SealError):
        open_blob(dek, SealedBlob(bytes(flipped), blob.nonce, blob.aad))


def test_blob_dict_round_trip() -> None:
    dek = os.urandom(DEK_BYTES)
    blob = seal(dek, b"payload", record_aad("alice", "rec1", "record"))
    restored = SealedBlob.from_dict(blob.to_dict())
    assert restored == blob
    assert open_blob(dek, restored) == b"payload"


def test_derive_dek_is_deterministic() -> None:
    salt = b"per-user-salt-123"
    a = derive_dek("correct horse battery staple", salt)
    b = derive_dek("correct horse battery staple", salt)
    assert a == b
    assert len(a) == DEK_BYTES
    # A different passphrase or salt yields a different key.
    assert derive_dek("other", salt) != a
    assert derive_dek("correct horse battery staple", b"different-salt") != a
