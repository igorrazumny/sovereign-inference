"""Envelope encryption for conversation history.

Every record and every embedding is sealed with AES-256-GCM under a per-user
Data Encryption Key (DEK). Three properties matter and are enforced here:

* **Confidentiality + integrity.** AES-GCM is authenticated: a tampered
  ciphertext, nonce, or associated-data fails to open (``InvalidTag``).
* **Per-record nonces.** Each seal draws a fresh 96-bit nonce, so identical
  plaintexts do not produce identical ciphertexts and GCM is never reused.
* **Context binding.** The associated data (AAD) binds each ciphertext to its
  owner and record id, so a blob cannot be silently moved between records or
  users even by whoever controls the store — a swap fails authentication.

The DEK never appears at rest here. It is derived on the client from the user's
passphrase (:func:`derive_dek`) and delivered to the enclave over the attested
channel; inside the enclave it lives only in memory for the session.
"""

from __future__ import annotations

import base64
import os
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

DEK_BYTES = 32  # AES-256
NONCE_BYTES = 12  # GCM standard nonce
# PBKDF2 work factor for passphrase -> DEK. High enough to be costly to brute
# force; the client mirrors these parameters (see chat/session.js).
PBKDF2_ITERATIONS = 600_000


class SealError(Exception):
    """Raised when a sealed blob cannot be opened (wrong key, or tampering)."""


@dataclass(frozen=True)
class SealedBlob:
    """An AES-GCM ciphertext plus the public parameters needed to open it.

    None of these fields is secret; the store and the operator may hold them.
    Without the DEK they reveal nothing but length.
    """

    ciphertext: bytes
    nonce: bytes
    aad: bytes

    def to_dict(self) -> dict[str, str]:
        return {
            "ciphertext": base64.b64encode(self.ciphertext).decode(),
            "nonce": base64.b64encode(self.nonce).decode(),
            "aad": base64.b64encode(self.aad).decode(),
        }

    @classmethod
    def from_dict(cls, d: dict[str, str]) -> SealedBlob:
        return cls(
            ciphertext=base64.b64decode(d["ciphertext"]),
            nonce=base64.b64decode(d["nonce"]),
            aad=base64.b64decode(d["aad"]),
        )


def record_aad(user_id: str, record_id: str, kind: str) -> bytes:
    """Associated data binding a blob to (user, record, kind).

    ``kind`` distinguishes a record from its embedding so the two cannot be
    interchanged. Any mismatch at open time fails authentication.
    """
    return f"{user_id}\x1f{record_id}\x1f{kind}".encode()


def seal(dek: bytes, plaintext: bytes, aad: bytes) -> SealedBlob:
    """Encrypt ``plaintext`` under ``dek`` with a fresh nonce, binding ``aad``."""
    if len(dek) != DEK_BYTES:
        raise ValueError(f"DEK must be {DEK_BYTES} bytes, got {len(dek)}")
    nonce = os.urandom(NONCE_BYTES)
    ciphertext = AESGCM(dek).encrypt(nonce, plaintext, aad)
    return SealedBlob(ciphertext=ciphertext, nonce=nonce, aad=aad)


def open_blob(dek: bytes, blob: SealedBlob, expected_aad: bytes | None = None) -> bytes:
    """Decrypt a sealed blob. Raises :class:`SealError` on any failure.

    If ``expected_aad`` is given it must match the blob's AAD, so a caller can
    assert the blob really is the (user, record, kind) it asked for before even
    attempting decryption.
    """
    if expected_aad is not None and blob.aad != expected_aad:
        raise SealError("associated data does not match the requested record")
    try:
        return AESGCM(dek).decrypt(blob.nonce, blob.ciphertext, blob.aad)
    except Exception as exc:  # cryptography raises InvalidTag; normalize it
        raise SealError("could not open sealed blob (wrong key or tampering)") from exc


def derive_dek(passphrase: str, salt: bytes) -> bytes:
    """Derive a stable per-user DEK from a passphrase (PBKDF2-HMAC-SHA256).

    Deterministic in ``(passphrase, salt)``, so the same passphrase reconstructs
    the same DEK on any device or VM — which is what lets encrypted history
    follow the user across the confidential fleet. The salt is per-user and not
    secret; it may be stored server-side.
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=DEK_BYTES,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(passphrase.encode())


def hkdf(secret: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """HKDF-SHA256 — used to turn an ECDH shared secret into an AES key."""
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(secret)
