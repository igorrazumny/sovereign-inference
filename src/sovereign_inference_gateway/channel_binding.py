"""Channel binding for the attested DEK-delivery path.

SEV-SNP ``report_data`` is 64 bytes. We fill it so a client can prove, from the
hardware report alone, that:

1. the report is fresh (commits to *their* nonce), and
2. the X25519 public key they will wrap a DEK to is the enclave's key — not an
   operator-substituted key served from a parallel endpoint.

Layout of the 64-byte ``report_data``:

  [0:32]  SHA-256( nonce_utf8 || enclave_x25519_pubkey || DOMAIN )
  [32:64] enclave X25519 public key (raw 32 bytes)

The domain separator keeps this binding from colliding with any other use of
``report_data`` (or any other SHA-256 preimage the enclave might produce).
"""

from __future__ import annotations

import hashlib
import hmac

# Must stay in lockstep with attestation/snp-verifier (Go) and the browser client.
CHANNEL_DOMAIN = b"sovereign-inference/channel/v1"
ENCLAVE_PUBKEY_BYTES = 32
REPORT_DATA_BYTES = 64
# Nonce is UTF-8; keep it short so client/CLI ergonomics stay simple.
MAX_NONCE_BYTES = 32


def build_report_data(nonce: str, enclave_public_key: bytes) -> bytes:
    """Build the 64-byte value embedded in the SEV-SNP report.

    Raises ``ValueError`` on malformed inputs — never silently pads wrong sizes.
    """
    if not nonce:
        raise ValueError("nonce must be non-empty")
    nonce_b = nonce.encode("utf-8")
    if len(nonce_b) > MAX_NONCE_BYTES:
        raise ValueError(f"nonce is {len(nonce_b)} bytes; max is {MAX_NONCE_BYTES}")
    if len(enclave_public_key) != ENCLAVE_PUBKEY_BYTES:
        raise ValueError(
            f"enclave public key must be {ENCLAVE_PUBKEY_BYTES} raw bytes, "
            f"got {len(enclave_public_key)}"
        )
    digest = hashlib.sha256(nonce_b + enclave_public_key + CHANNEL_DOMAIN).digest()
    return digest + enclave_public_key


def check_channel_binding(
    report_data: bytes | str,
    nonce: str,
    enclave_public_key: bytes,
) -> bool:
    """Return True iff ``report_data`` commits to both ``nonce`` and the key.

    ``report_data`` may be raw bytes or a hex string (as returned by the gateway).
    """
    if isinstance(report_data, str):
        try:
            report_data = bytes.fromhex(report_data)
        except ValueError:
            return False
    if len(report_data) != REPORT_DATA_BYTES:
        return False
    try:
        expected = build_report_data(nonce, enclave_public_key)
    except ValueError:
        return False
    # Constant-time compare so a remote client does not leak binding structure.
    return hmac.compare_digest(report_data, expected)


def report_data_hex(nonce: str, enclave_public_key: bytes) -> str:
    return build_report_data(nonce, enclave_public_key).hex()
