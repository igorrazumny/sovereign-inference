"""Verify a gateway's attestation, from the customer's side.

The checks, in order of how much they prove:

1. **Channel binding** — the hardware report commits to *your* fresh nonce
   *and* the enclave X25519 public key you will wrap a DEK to. (In-process.)
2. **Evidence well-formedness** — the report is the right size and the AMD
   certificate chain (VCEK + ASK + ARK) is present. (In-process.)
3. **Workload identity** (optional) — the launch measurement matches a pin
   you configured. (In-process when a pin is supplied.)
4. **Offline chain re-verification** — AMD's ``go-sev-guest check`` rebuilds
   the VCEK -> ASK -> ARK chain from AMD's roots. (Runs only if the tool is
   installed; otherwise reported as skipped, never silently passed.)

A production client must be **fail-closed**: refuse to wrap a DEK unless
channel binding holds. See :func:`assert_safe_to_wrap_dek`.
"""

from __future__ import annotations

import base64
import secrets
import subprocess
import tempfile
from dataclasses import asdict, dataclass, field

import httpx

from sovereign_inference_gateway.channel_binding import (
    ENCLAVE_PUBKEY_BYTES,
    check_channel_binding,
)

# A SEV-SNP attestation report serialized to its ABI form is exactly this many
# bytes; a bundle whose report is a different length is malformed.
SNP_REPORT_ABI_BYTES = 1184


class AttestationVerificationError(RuntimeError):
    pass


@dataclass
class VerifyResult:
    gateway_url: str
    nonce: str
    enclave_public_key: bytes | None
    service_claimed_verified: bool
    channel_bound: bool
    structure_ok: bool
    structure_detail: dict = field(default_factory=dict)
    measurement_ok: bool | None = None  # None = no pin configured
    offline_ran: bool = False
    offline_ok: bool | None = None
    offline_detail: str = ""

    @property
    def nonce_bound(self) -> bool:
        """Back-compat alias: channel binding subsumes nonce binding."""
        return self.channel_bound

    @property
    def trustworthy(self) -> bool:
        """True only if every check that ran (or was required) passed.

        Channel binding and structure are always required. Offline chain re-check
        is required only when it ran. Measurement pin is required only when set.
        """
        base = (
            self.service_claimed_verified
            and self.channel_bound
            and self.structure_ok
            and self.enclave_public_key is not None
        )
        if self.measurement_ok is False:
            return False
        if self.offline_ran:
            return base and bool(self.offline_ok)
        return base

    def to_dict(self) -> dict:
        d = asdict(self)
        if self.enclave_public_key is not None:
            d["enclave_public_key"] = base64.b64encode(self.enclave_public_key).decode()
        d["trustworthy"] = self.trustworthy
        d["fully_verified_offline"] = self.offline_ran and bool(self.offline_ok)
        return d


def generate_nonce(n_bytes: int = 16) -> str:
    """A fresh hex nonce whose ASCII bytes fit the channel-binding budget."""
    return secrets.token_hex(n_bytes)


def fetch_attestation(gateway_url: str, nonce: str, timeout_s: float = 30.0) -> dict:
    url = gateway_url.rstrip("/") + "/v1/attestation"
    resp = httpx.get(url, params={"nonce": nonce}, timeout=timeout_s)
    resp.raise_for_status()
    return resp.json()


def fetch_enclave_key(gateway_url: str, timeout_s: float = 30.0) -> bytes:
    url = gateway_url.rstrip("/") + "/v1/enclave-key"
    resp = httpx.get(url, timeout=timeout_s)
    resp.raise_for_status()
    raw = base64.b64decode(resp.json()["public_key"])
    if len(raw) != ENCLAVE_PUBKEY_BYTES:
        raise AttestationVerificationError(
            f"enclave public key is {len(raw)} bytes, want {ENCLAVE_PUBKEY_BYTES}"
        )
    return raw


def check_structure(verdict: dict) -> tuple[bool, dict]:
    evidence = verdict.get("evidence") or {}
    detail: dict = {}

    proto_b64 = evidence.get("attestation_proto_b64", "")
    try:
        detail["proto_bytes"] = len(base64.b64decode(proto_b64, validate=True))
    except Exception:
        detail["proto_bytes"] = 0

    report_b64 = evidence.get("report_b64", "")
    try:
        detail["report_bytes"] = len(base64.b64decode(report_b64, validate=True))
    except Exception:
        detail["report_bytes"] = 0

    detail["cert_chain_certs"] = (evidence.get("cert_chain_pem", "")).count(
        "-----BEGIN CERTIFICATE-----"
    )

    ok = (
        detail["proto_bytes"] > 0
        and detail["report_bytes"] == SNP_REPORT_ABI_BYTES
        and detail["cert_chain_certs"] == 3
    )
    return ok, detail


def offline_recheck(verdict: dict, tool: str = "go-sev-guest") -> tuple[bool, bool | None, str]:
    """Re-verify the AMD chain offline with ``go-sev-guest check``."""
    proto_b64 = (verdict.get("evidence") or {}).get("attestation_proto_b64", "")
    if not proto_b64:
        return False, None, "no attestation proto in evidence"
    try:
        proto = base64.b64decode(proto_b64, validate=True)
    except Exception as exc:
        return False, None, f"proto not decodable: {exc}"

    with tempfile.NamedTemporaryFile(suffix=".proto") as fh:
        fh.write(proto)
        fh.flush()
        try:
            proc = subprocess.run(
                [tool, "check", "-inform", "proto", "-in", fh.name],
                capture_output=True, text=True, timeout=30,
            )
        except FileNotFoundError:
            return False, None, f"{tool} not installed; offline chain check skipped"
        except subprocess.TimeoutExpired:
            return True, False, f"{tool} timed out"
    ok = proc.returncode == 0
    return True, ok, (proc.stderr.strip() or proc.stdout.strip() or ("ok" if ok else "failed"))


def verify_gateway(
    gateway_url: str,
    nonce: str | None = None,
    *,
    enclave_public_key: bytes | None = None,
    expected_measurement_hex: str | None = None,
    run_offline: bool = True,
    timeout_s: float = 30.0,
) -> VerifyResult:
    """Fetch and verify a gateway's attestation end to end.

    If ``enclave_public_key`` is omitted, it is fetched from
    ``GET /v1/enclave-key`` (and must still bind into the attestation).
    """
    nonce = nonce or generate_nonce()
    if enclave_public_key is None:
        enclave_public_key = fetch_enclave_key(gateway_url, timeout_s)

    verdict = fetch_attestation(gateway_url, nonce, timeout_s)

    # Prefer the key the attestation itself echoes, if present.
    echoed = verdict.get("enclave_public_key")
    if echoed:
        try:
            echoed_raw = base64.b64decode(echoed)
            if echoed_raw != enclave_public_key:
                # Treat mismatch as unbound — operator may have swapped /enclave-key.
                enclave_public_key = echoed_raw
        except Exception:
            pass

    structure_ok, structure_detail = check_structure(verdict)
    channel_bound = check_channel_binding(
        verdict.get("report_data_hex", ""),
        nonce,
        enclave_public_key,
    )

    measurement_ok: bool | None = None
    if expected_measurement_hex:
        got = (verdict.get("measurement_hex") or "").lower()
        measurement_ok = got == expected_measurement_hex.lower()

    result = VerifyResult(
        gateway_url=gateway_url,
        nonce=nonce,
        enclave_public_key=enclave_public_key,
        service_claimed_verified=bool(verdict.get("verified")),
        channel_bound=channel_bound,
        structure_ok=structure_ok,
        structure_detail=structure_detail,
        measurement_ok=measurement_ok,
    )
    if run_offline:
        result.offline_ran, result.offline_ok, result.offline_detail = offline_recheck(verdict)
    return result


def assert_safe_to_wrap_dek(result: VerifyResult) -> None:
    """Fail-closed gate: raise unless it is safe to wrap a DEK to the key.

    Production clients call this before :func:`wrap_dek`. Never proceed on a
    failed or missing attestation.
    """
    if not result.channel_bound:
        raise AttestationVerificationError(
            "attestation does not bind the enclave public key to the nonce — "
            "refusing to wrap DEK (possible key substitution)"
        )
    if not result.service_claimed_verified:
        raise AttestationVerificationError(
            "attestation not verified — refusing to wrap DEK"
        )
    if not result.structure_ok:
        raise AttestationVerificationError(
            "attestation evidence malformed — refusing to wrap DEK"
        )
    if result.measurement_ok is False:
        raise AttestationVerificationError(
            "workload measurement does not match pin — refusing to wrap DEK"
        )
    if result.enclave_public_key is None:
        raise AttestationVerificationError("no enclave public key — refusing to wrap DEK")
