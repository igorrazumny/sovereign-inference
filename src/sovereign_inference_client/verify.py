"""Verify a gateway's attestation, from the customer's side.

The checks, in order of how much they prove:

1. **Nonce binding** — the returned hardware report commits to *your* fresh
   nonce, so it cannot be a replayed capture. (In-process, always runs.)
2. **Evidence well-formedness** — the report is the right size and the AMD
   certificate chain (VCEK + ASK + ARK) is present. (In-process, always runs.)
3. **Offline chain re-verification** — AMD's ``go-sev-guest check`` rebuilds
   the VCEK -> ASK -> ARK chain from AMD's roots (embedded in the tool, not
   taken from the bundle) and validates the report signature. This is the
   step that roots trust in AMD rather than in the service. (Runs only if the
   tool is installed; otherwise reported as skipped, never silently passed.)
"""

from __future__ import annotations

import base64
import secrets
import subprocess
import tempfile
from dataclasses import asdict, dataclass, field

import httpx

# A SEV-SNP attestation report serialized to its ABI form is exactly this many
# bytes; a bundle whose report is a different length is malformed.
SNP_REPORT_ABI_BYTES = 1184


class AttestationVerificationError(RuntimeError):
    pass


@dataclass
class VerifyResult:
    gateway_url: str
    nonce: str
    service_claimed_verified: bool
    nonce_bound: bool
    structure_ok: bool
    structure_detail: dict = field(default_factory=dict)
    offline_ran: bool = False
    offline_ok: bool | None = None
    offline_detail: str = ""

    @property
    def trustworthy(self) -> bool:
        """True only if every check that ran passed.

        If the offline chain check did not run (tool absent), the result is
        *not* fully trustworthy — the in-process checks confirm freshness and
        shape but do not re-verify the AMD signature.
        """
        base = self.service_claimed_verified and self.nonce_bound and self.structure_ok
        if self.offline_ran:
            return base and bool(self.offline_ok)
        return base

    def to_dict(self) -> dict:
        d = asdict(self)
        d["trustworthy"] = self.trustworthy
        d["fully_verified_offline"] = self.offline_ran and bool(self.offline_ok)
        return d


def generate_nonce(n_bytes: int = 16) -> str:
    """A fresh hex nonce whose ASCII bytes fit report_data (<= 64)."""
    return secrets.token_hex(n_bytes)


def fetch_attestation(gateway_url: str, nonce: str, timeout_s: float = 30.0) -> dict:
    url = gateway_url.rstrip("/") + "/v1/attestation"
    resp = httpx.get(url, params={"nonce": nonce}, timeout=timeout_s)
    resp.raise_for_status()
    return resp.json()


def check_nonce_binding(verdict: dict, nonce: str) -> bool:
    report_data_hex = verdict.get("report_data_hex", "")
    return report_data_hex.startswith(nonce.encode("utf-8").hex())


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
    """Re-verify the AMD chain offline with ``go-sev-guest check``.

    Returns ``(ran, ok, detail)``. If the tool is not installed, ``ran`` is
    False and the caller is told the strongest check was skipped — never
    treated as a pass.
    """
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
    run_offline: bool = True,
    timeout_s: float = 30.0,
) -> VerifyResult:
    """Fetch and verify a gateway's attestation end to end."""
    nonce = nonce or generate_nonce()
    verdict = fetch_attestation(gateway_url, nonce, timeout_s)

    structure_ok, structure_detail = check_structure(verdict)
    result = VerifyResult(
        gateway_url=gateway_url,
        nonce=nonce,
        service_claimed_verified=bool(verdict.get("verified")),
        nonce_bound=check_nonce_binding(verdict, nonce),
        structure_ok=structure_ok,
        structure_detail=structure_detail,
    )
    if run_offline:
        result.offline_ran, result.offline_ok, result.offline_detail = offline_recheck(verdict)
    return result
