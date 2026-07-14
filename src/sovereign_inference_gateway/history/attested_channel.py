"""Delivering the user's key to the enclave — and to nowhere else.

This is the crux of the design. The history is sealed under the user's DEK
(:mod:`crypto`); the question is how the enclave gets that DEK without the cloud
operator ever seeing it.

The flow:

1. **At boot**, the enclave generates an ephemeral X25519 key pair. The public
   key is bound into the SEV-SNP attestation report (it goes in ``report_data``,
   or is served alongside the attestation and covered by it) and published at
   ``GET /v1/enclave-key``. The private key never leaves enclave memory.
2. **The client** fetches the attestation and the enclave public key, verifies
   the report against AMD's chain (see ``attestation/snp-verifier``) so it knows
   the public key belongs to a genuine, current SEV-SNP enclave running the
   expected policy — *not* an operator-supplied key.
3. **The client wraps** the DEK to that attested public key: an ephemeral
   client X25519 key, ECDH to the enclave public key, HKDF to an AES key, then
   AES-256-GCM over the DEK (:func:`wrap_dek`).
4. **The enclave unwraps** the DEK with its private key (:func:`unwrap_dek`) and
   holds it only in memory, bound to a session (see :mod:`session`).

Because the wrap targets a key the client *verified* is enclave-resident, and
because SEV-SNP keeps enclave memory encrypted from the host, the operator can
run the service without ever being able to unwrap or read the DEK. The
attestation *binding* (step 1) is what makes the enclave key trustworthy; this
module implements the cryptographic wrap/unwrap around it. Pinning the exact
enclave code (workload identity) is the further layer discussed in
``docs/threat-model.md``.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from sovereign_inference_gateway.history.crypto import NONCE_BYTES, SealError, hkdf

# HKDF context for the DEK-wrapping key. Distinct from any other HKDF use so a
# key derived here can never collide with a key derived elsewhere.
_WRAP_INFO = b"sovereign-inference/dek-wrap/v1"
# The wrap AAD also carries a version so the format can evolve without ambiguity.
_WRAP_AAD = b"sovereign-inference/dek-wrap/v1"


def _pub_bytes(pub: X25519PublicKey) -> bytes:
    return pub.public_bytes(Encoding.Raw, PublicFormat.Raw)


@dataclass(frozen=True)
class WrappedDEK:
    """A DEK encrypted to the enclave's attested public key.

    Carries the client's ephemeral public key (so the enclave can complete the
    ECDH), the GCM nonce, and the ciphertext. Safe to send over the wire and
    through the operator; useless without the enclave private key.
    """

    client_public_key: bytes
    nonce: bytes
    ciphertext: bytes

    def to_dict(self) -> dict[str, str]:
        return {
            "client_public_key": base64.b64encode(self.client_public_key).decode(),
            "nonce": base64.b64encode(self.nonce).decode(),
            "ciphertext": base64.b64encode(self.ciphertext).decode(),
        }

    @classmethod
    def from_dict(cls, d: dict[str, str]) -> WrappedDEK:
        return cls(
            client_public_key=base64.b64decode(d["client_public_key"]),
            nonce=base64.b64decode(d["nonce"]),
            ciphertext=base64.b64decode(d["ciphertext"]),
        )


class EnclaveChannel:
    """The enclave side: an ephemeral X25519 key generated at boot.

    The private key stays in this object (i.e. in enclave memory). The public
    key is what gets bound into the attestation and published.
    """

    def __init__(self, private_key: X25519PrivateKey | None = None) -> None:
        self._private = private_key or X25519PrivateKey.generate()
        self._public_bytes = _pub_bytes(self._private.public_key())

    @property
    def public_key(self) -> bytes:
        """Raw 32-byte X25519 public key (bind this into ``report_data``)."""
        return self._public_bytes

    def public_key_b64(self) -> str:
        return base64.b64encode(self._public_bytes).decode()

    def unwrap_dek(self, wrapped: WrappedDEK) -> bytes:
        """Recover the DEK from a :class:`WrappedDEK`. Runs inside the enclave.

        Raises :class:`SealError` if the wrap does not authenticate (wrong
        target key, tampering, or a malformed client key).
        """
        try:
            client_pub = X25519PublicKey.from_public_bytes(wrapped.client_public_key)
            shared = self._private.exchange(client_pub)
            wrap_key = hkdf(shared, salt=wrapped.client_public_key + self._public_bytes,
                            info=_WRAP_INFO)
            return AESGCM(wrap_key).decrypt(wrapped.nonce, wrapped.ciphertext, _WRAP_AAD)
        except Exception as exc:
            raise SealError("could not unwrap DEK for this enclave") from exc


def wrap_dek(dek: bytes, enclave_public_key: bytes) -> WrappedDEK:
    """Client side: wrap ``dek`` to the enclave's attested public key.

    The caller MUST have verified ``enclave_public_key`` against a fresh SEV-SNP
    attestation before calling this — otherwise the DEK could be wrapped to a
    key the operator controls. See the module docstring.
    """
    import os

    enclave_pub = X25519PublicKey.from_public_bytes(enclave_public_key)
    ephemeral = X25519PrivateKey.generate()
    client_pub = _pub_bytes(ephemeral.public_key())
    shared = ephemeral.exchange(enclave_pub)
    wrap_key = hkdf(shared, salt=client_pub + enclave_public_key, info=_WRAP_INFO)
    nonce = os.urandom(NONCE_BYTES)
    ciphertext = AESGCM(wrap_key).encrypt(nonce, dek, _WRAP_AAD)
    return WrappedDEK(client_public_key=client_pub, nonce=nonce, ciphertext=ciphertext)
