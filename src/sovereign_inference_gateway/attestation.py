"""Attestation wrapper.

Invokes the standalone Go verifier (``attestation/snp-verifier``) which
collects a nonce-bound AMD SEV-SNP hardware report on this Confidential VM and
verifies the AMD certificate chain (VCEK -> ASK -> ARK) locally. The verifier
emits a self-contained evidence bundle that a third party re-checks offline
with ``go-sev-guest check`` — so the caller does not have to trust this
service's ``verified`` boolean; they verify the silicon themselves (see
``src/sovereign_inference_client`` and ``docs/verify-it-yourself.md``).

If the verifier binary is absent or the host is not a genuine SEV-SNP CVM,
verification fails loudly (the endpoint returns 503) rather than returning a
hollow success.
"""

from __future__ import annotations

import json
import subprocess

from sovereign_inference_gateway.config import Settings


class AttestationError(RuntimeError):
    pass


def verify_attestation(nonce: str, settings: Settings) -> dict:
    """Collect and verify a nonce-bound SEV-SNP report.

    Returns the verifier's verdict dict (``verified``, ``report_data_hex``,
    ``measurement_hex``, ``chip_id_hex``, TCB fields, and a nested ``evidence``
    bundle). Raises :class:`AttestationError` on any failure.

    The nonce is passed verbatim as raw bytes (<= 64) and embedded into
    ``report_data``; a caller confirms freshness by checking that
    ``report_data_hex`` begins with ``hex(nonce)``.
    """
    if not nonce or len(nonce.encode("utf-8")) > 64:
        raise AttestationError("nonce must be 1..64 bytes")

    argv = [
        settings.snp_verifier_path,
        "--nonce", nonce,
        "--min-tcb-bootloader", str(settings.min_tcb_bootloader),
        "--min-tcb-tee", str(settings.min_tcb_tee),
        "--min-tcb-snp", str(settings.min_tcb_snp),
        "--min-tcb-microcode", str(settings.min_tcb_microcode),
    ]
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
    return verdict
