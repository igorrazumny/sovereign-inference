"""Attestation wrapper.

Invokes the standalone Go verifier (``attestation/snp-verifier``) which
collects a channel-bound AMD SEV-SNP hardware report on this Confidential VM
and verifies the AMD certificate chain (VCEK -> ASK -> ARK) locally. The
verifier embeds both the caller's freshness nonce *and* the enclave's X25519
public key into ``report_data`` (see :mod:`channel_binding`) so a third party
can re-check offline that the key they wrap a DEK to is the enclave's key —
not an operator-substituted one.

If the verifier binary is absent or the host is not a genuine SEV-SNP CVM,
verification fails loudly (the endpoint returns 503) rather than returning a
hollow success.
"""

from __future__ import annotations

import json
import subprocess

from sovereign_inference_gateway.channel_binding import (
    ENCLAVE_PUBKEY_BYTES,
    build_report_data,
)
from sovereign_inference_gateway.config import Settings


class AttestationError(RuntimeError):
    pass


def verify_attestation(
    nonce: str,
    settings: Settings,
    *,
    enclave_public_key: bytes,
) -> dict:
    """Collect and verify a channel-bound SEV-SNP report.

    Returns the verifier's verdict dict (``verified``, ``report_data_hex``,
    ``measurement_hex``, ``chip_id_hex``, TCB fields, and a nested ``evidence``
    bundle). Raises :class:`AttestationError` on any failure.

    ``enclave_public_key`` is the raw 32-byte X25519 public key published at
    ``GET /v1/enclave-key``. It is bound into ``report_data`` so a client can
    refuse to wrap a DEK to any other key.
    """
    if len(enclave_public_key) != ENCLAVE_PUBKEY_BYTES:
        raise AttestationError(
            f"enclave public key must be {ENCLAVE_PUBKEY_BYTES} bytes"
        )
    try:
        expected_rd = build_report_data(nonce, enclave_public_key)
    except ValueError as exc:
        raise AttestationError(str(exc)) from exc

    argv = [
        settings.snp_verifier_path,
        "--nonce", nonce,
        "--enclave-pubkey-hex", enclave_public_key.hex(),
        "--min-tcb-bootloader", str(settings.min_tcb_bootloader),
        "--min-tcb-tee", str(settings.min_tcb_tee),
        "--min-tcb-snp", str(settings.min_tcb_snp),
        "--min-tcb-microcode", str(settings.min_tcb_microcode),
    ]
    if settings.expected_measurement_hex:
        argv.extend(["--expected-measurement-hex", settings.expected_measurement_hex])

    try:
        proc = subprocess.run(
            argv, capture_output=True, text=True, timeout=settings.snp_verifier_timeout_s
        )
    except FileNotFoundError as exc:
        raise AttestationError(f"verifier not found at {settings.snp_verifier_path}") from exc
    except subprocess.TimeoutExpired as exc:
        raise AttestationError("verifier timed out") from exc

    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or "unknown error"
        raise AttestationError(f"verification failed: {detail}")

    try:
        verdict = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise AttestationError("verifier produced non-JSON output") from exc

    if not verdict.get("verified"):
        raise AttestationError("verifier did not return verified=true")

    # Defense in depth: even if the Go binary is wrong, refuse a report whose
    # report_data does not match the binding we asked for.
    got = (verdict.get("report_data_hex") or "").lower()
    if got != expected_rd.hex():
        raise AttestationError(
            "verifier report_data does not match channel binding "
            "(nonce + enclave public key)"
        )

    if settings.expected_measurement_hex:
        got_m = (verdict.get("measurement_hex") or "").lower()
        want_m = settings.expected_measurement_hex.lower()
        if got_m != want_m:
            raise AttestationError(
                f"workload measurement mismatch: got {got_m}, expected {want_m}"
            )

    return verdict
