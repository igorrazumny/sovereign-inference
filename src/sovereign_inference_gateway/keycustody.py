"""Key custody interfaces.

The keys that guard the confidential boundary — the public-edge TLS key, and
the keys on every internal hop — must never be readable by the infrastructure
operator. A key the cloud operator can read is a key that dissolves the
guarantee the rest of the system is built on, so a sovereign design cannot use
the hyperscaler's managed key or secret store for them.

This module defines the *interface* two custody models present. The interfaces
are real and typed; the enclave-bound implementations are the harder target
written up in ``docs/design-key-custody.md`` — their methods raise
:class:`NotImplementedError` here rather than pretend to be done. A convenience
deployment that stores the boundary key in a managed secret store is exactly
the anti-pattern this interface exists to replace, so no such implementation
ships.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass(frozen=True)
class KeyHandle:
    """A reference to a key whose private half is held inside the boundary.

    Only the public half and (optionally) the attestation that binds it are
    ever exposed; the private key never leaves the trust domain in plaintext.
    """

    key_id: str
    public_key_pem: str
    #: base64 SEV-SNP attestation whose report_data commits to this public key,
    #: proving the key was generated inside a genuine enclave. ``None`` until
    #: attestation binding is implemented.
    bound_attestation_b64: str | None = None


class KeyCustody(ABC):
    """Where a boundary key lives and how it is released for use."""

    @abstractmethod
    def generate_boundary_key(self, key_id: str) -> KeyHandle:
        """Generate a keypair whose private half never leaves the boundary."""

    @abstractmethod
    def release_for_use(self, key_id: str, attestation_b64: str) -> bytes:
        """Release usable key material only against an acceptable attestation."""


class EnclaveHeldKeyCustody(KeyCustody):
    """Keys generated and sealed inside the SEV-SNP enclave.

    Target design (``docs/design-key-custody.md``): the keypair is generated
    inside the enclave, the private half is sealed to the measured launch state
    (so it is recoverable only by the same enclave), and the public half is
    bound into the enclave's SEV-SNP attestation. Nothing the infrastructure
    operator can read ever suffices to reconstruct the private key.

    Implementing this requires SEV-SNP sealing/derived-key primitives and is the
    work tracked in the design doc; the methods below are intentionally not
    implemented rather than faked.
    """

    def generate_boundary_key(self, key_id: str) -> KeyHandle:
        raise NotImplementedError(
            "enclave-held key generation requires SEV-SNP sealing; "
            "see docs/design-key-custody.md"
        )

    def release_for_use(self, key_id: str, attestation_b64: str) -> bytes:
        raise NotImplementedError(
            "attestation-gated in-enclave release is a design target; "
            "see docs/design-key-custody.md"
        )


class CustomerReleaseKeyCustody(KeyCustody):
    """Strongest form: the *customer* holds the release decision.

    The private key is generated in the enclave as above, but usable material
    is released only when a customer-controlled HSM or key-management service
    validates the enclave's attestation. This removes even the operator of this
    service from the trust base for key release. See ``docs/design-key-custody.md``.
    """

    def generate_boundary_key(self, key_id: str) -> KeyHandle:
        raise NotImplementedError(
            "customer-released custody builds on enclave-held custody; "
            "see docs/design-key-custody.md"
        )

    def release_for_use(self, key_id: str, attestation_b64: str) -> bytes:
        raise NotImplementedError(
            "release is gated by a customer-operated HSM/KMS validating the "
            "enclave attestation; see docs/design-key-custody.md"
        )
