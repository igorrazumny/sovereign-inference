"""Test helpers shared across modules."""

from __future__ import annotations

import base64

from sovereign_inference_client.verify import SNP_REPORT_ABI_BYTES
from sovereign_inference_gateway.channel_binding import report_data_hex


def make_verdict(
    nonce: str,
    enclave_public_key: bytes,
    *,
    report_bytes: int = SNP_REPORT_ABI_BYTES,
    certs: int = 3,
    measurement_hex: str | None = None,
    bind: bool = True,
) -> dict:
    """Build a well-formed attestation verdict.

    When ``bind`` is True (default), ``report_data_hex`` is the real channel
    binding over ``(nonce, enclave_public_key)``. When False, report_data is
    garbage — used by substitution / unbound negative tests.
    """
    if bind:
        rd_hex = report_data_hex(nonce, enclave_public_key)
    else:
        rd_hex = "00" * 64
    cert = "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n"
    return {
        "verified": True,
        "report_data_hex": rd_hex,
        "measurement_hex": measurement_hex or ("ab" * 48),
        "chip_id_hex": "cd" * 64,
        "nonce": nonce,
        "enclave_public_key": base64.b64encode(enclave_public_key).decode(),
        "evidence": {
            "attestation_proto_b64": base64.b64encode(b"\x01\x02\x03proto").decode(),
            "report_b64": base64.b64encode(b"\x00" * report_bytes).decode(),
            "cert_chain_pem": cert * certs,
        },
    }
