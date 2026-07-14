from __future__ import annotations

import base64
import os

import httpx
import pytest
import respx

from helpers import make_verdict
from sovereign_inference_client.verify import (
    AttestationVerificationError,
    assert_safe_to_wrap_dek,
    check_structure,
    generate_nonce,
    verify_gateway,
)
from sovereign_inference_gateway.channel_binding import check_channel_binding

GATEWAY = "https://gateway.example"
ATT_URL = GATEWAY + "/v1/attestation"
KEY_URL = GATEWAY + "/v1/enclave-key"


def test_generated_nonce_fits_budget():
    n = generate_nonce()
    assert 8 <= len(n.encode()) <= 32


def test_structure_checks_report_size_and_cert_count():
    pub = os.urandom(32)
    ok, detail = check_structure(make_verdict("abcd1234", pub))
    assert ok
    assert detail["report_bytes"] == 1184
    assert detail["cert_chain_certs"] == 3

    bad, detail = check_structure(
        make_verdict("abcd1234", pub, report_bytes=100, certs=1)
    )
    assert not bad


@respx.mock
def test_verify_gateway_channel_bound():
    pub = os.urandom(32)
    pub_b64 = base64.b64encode(pub).decode()

    def att_handler(request):
        nonce = request.url.params.get("nonce")
        return httpx.Response(200, json=make_verdict(nonce, pub))

    respx.get(ATT_URL).mock(side_effect=att_handler)
    respx.get(KEY_URL).mock(
        return_value=httpx.Response(
            200, json={"public_key": pub_b64, "algorithm": "X25519"}
        )
    )
    res = verify_gateway(GATEWAY, run_offline=True)
    assert res.service_claimed_verified
    assert res.channel_bound
    assert res.structure_ok
    assert res.offline_ran is False
    assert res.trustworthy is True
    assert_safe_to_wrap_dek(res)


@respx.mock
def test_verify_gateway_detects_key_substitution():
    """Operator serves a report bound to key A but the client is handed key B."""
    real = os.urandom(32)
    attacker = os.urandom(32)
    nonce = "freshNonce42"

    # Attestation bound to the real enclave key (what hardware would report).
    verdict = make_verdict(nonce, real)
    # Do not echo enclave_public_key — force the client to trust /enclave-key.
    verdict.pop("enclave_public_key", None)
    respx.get(ATT_URL).mock(return_value=httpx.Response(200, json=verdict))
    respx.get(KEY_URL).mock(
        return_value=httpx.Response(
            200,
            json={
                "public_key": base64.b64encode(attacker).decode(),
                "algorithm": "X25519",
            },
        )
    )
    res = verify_gateway(GATEWAY, nonce=nonce, run_offline=False)
    assert res.channel_bound is False
    assert res.trustworthy is False
    with pytest.raises(AttestationVerificationError):
        assert_safe_to_wrap_dek(res)
    # Direct binding check: the report for `real` does not authorize `attacker`.
    assert check_channel_binding(verdict["report_data_hex"], nonce, attacker) is False


@respx.mock
def test_verify_gateway_unbound_report_not_trustworthy():
    pub = os.urandom(32)
    pub_b64 = base64.b64encode(pub).decode()
    respx.get(ATT_URL).mock(
        return_value=httpx.Response(
            200, json=make_verdict("freshNonce99", pub, bind=False)
        )
    )
    respx.get(KEY_URL).mock(
        return_value=httpx.Response(
            200, json={"public_key": pub_b64, "algorithm": "X25519"}
        )
    )
    res = verify_gateway(GATEWAY, nonce="freshNonce99", run_offline=False)
    assert res.channel_bound is False
    assert res.trustworthy is False
    with pytest.raises(AttestationVerificationError):
        assert_safe_to_wrap_dek(res)


@respx.mock
def test_measurement_pin_mismatch_fails_closed():
    pub = os.urandom(32)
    pub_b64 = base64.b64encode(pub).decode()
    respx.get(ATT_URL).mock(
        return_value=httpx.Response(
            200,
            json=make_verdict("freshNonce01", pub, measurement_hex="aa" * 48),
        )
    )
    respx.get(KEY_URL).mock(
        return_value=httpx.Response(
            200, json={"public_key": pub_b64, "algorithm": "X25519"}
        )
    )
    res = verify_gateway(
        GATEWAY,
        nonce="freshNonce01",
        expected_measurement_hex="bb" * 48,
        run_offline=False,
    )
    assert res.measurement_ok is False
    assert res.trustworthy is False
    with pytest.raises(AttestationVerificationError):
        assert_safe_to_wrap_dek(res)


def test_assert_safe_rejects_unverified():
    from sovereign_inference_client.verify import VerifyResult

    bad = VerifyResult(
        gateway_url=GATEWAY,
        nonce="n",
        enclave_public_key=os.urandom(32),
        service_claimed_verified=False,
        channel_bound=True,
        structure_ok=True,
    )
    with pytest.raises(AttestationVerificationError):
        assert_safe_to_wrap_dek(bad)
