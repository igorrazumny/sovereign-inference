"""Attested-channel DEK wrap/unwrap: round-trip and rejection."""

from __future__ import annotations

import os

import pytest

from sovereign_inference_gateway.history.attested_channel import (
    EnclaveChannel,
    WrappedDEK,
    wrap_dek,
)
from sovereign_inference_gateway.history.crypto import DEK_BYTES, SealError


def test_wrap_unwrap_round_trip() -> None:
    enclave = EnclaveChannel()
    dek = os.urandom(DEK_BYTES)
    wrapped = wrap_dek(dek, enclave.public_key)
    assert enclave.unwrap_dek(wrapped) == dek


def test_wrap_is_opaque_without_enclave_key() -> None:
    """The wrap ciphertext must not equal the DEK (it is genuinely encrypted)."""
    enclave = EnclaveChannel()
    dek = os.urandom(DEK_BYTES)
    wrapped = wrap_dek(dek, enclave.public_key)
    assert dek not in wrapped.ciphertext
    assert wrapped.client_public_key != enclave.public_key


def test_wrong_enclave_cannot_unwrap() -> None:
    """A DEK wrapped to enclave A does not unwrap in enclave B."""
    a, b = EnclaveChannel(), EnclaveChannel()
    wrapped = wrap_dek(os.urandom(DEK_BYTES), a.public_key)
    with pytest.raises(SealError):
        b.unwrap_dek(wrapped)


def test_tampered_wrap_rejected() -> None:
    enclave = EnclaveChannel()
    wrapped = wrap_dek(os.urandom(DEK_BYTES), enclave.public_key)
    flipped = bytearray(wrapped.ciphertext)
    flipped[0] ^= 0x01
    bad = WrappedDEK(wrapped.client_public_key, wrapped.nonce, bytes(flipped))
    with pytest.raises(SealError):
        enclave.unwrap_dek(bad)


def test_wrapped_dict_round_trip() -> None:
    enclave = EnclaveChannel()
    dek = os.urandom(DEK_BYTES)
    wrapped = wrap_dek(dek, enclave.public_key)
    restored = WrappedDEK.from_dict(wrapped.to_dict())
    assert enclave.unwrap_dek(restored) == dek
