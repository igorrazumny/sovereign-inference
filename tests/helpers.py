"""Test helpers shared across modules."""

from __future__ import annotations

import base64

from sovereign_inference_client.verify import SNP_REPORT_ABI_BYTES


def make_verdict(nonce: str, *, report_bytes: int = SNP_REPORT_ABI_BYTES, certs: int = 3) -> dict:
    """Build a well-formed attestation verdict for a given nonce.

    report_data is the nonce's ASCII bytes, zero-padded to 64 — exactly what
    the Go verifier embeds — so the nonce-binding check has real semantics.
    """
    report_data = nonce.encode("utf-8").ljust(64, b"\x00")
    cert = "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n"
    return {
        "verified": True,
        "report_data_hex": report_data.hex(),
        "measurement_hex": "ab" * 48,
        "chip_id_hex": "cd" * 64,
        "nonce": nonce,
        "evidence": {
            "attestation_proto_b64": base64.b64encode(b"\x01\x02\x03proto").decode(),
            "report_b64": base64.b64encode(b"\x00" * report_bytes).decode(),
            "cert_chain_pem": cert * certs,
        },
    }
