from __future__ import annotations

import httpx
import respx

from helpers import make_verdict
from sovereign_inference_client.verify import (
    check_nonce_binding,
    check_structure,
    generate_nonce,
    verify_gateway,
)

GATEWAY = "https://gateway.example"
ATT_URL = GATEWAY + "/v1/attestation"


def test_generated_nonce_fits_report_data():
    n = generate_nonce()
    assert len(n.encode()) <= 64


def test_nonce_binding_true_and_false():
    nonce = "cafebabe0001"
    good = make_verdict(nonce)
    assert check_nonce_binding(good, nonce) is True
    # a report bound to a different nonce must not pass
    assert check_nonce_binding(good, "deadbeef9999") is False


def test_structure_checks_report_size_and_cert_count():
    ok, detail = check_structure(make_verdict("abcd1234"))
    assert ok
    assert detail["report_bytes"] == 1184
    assert detail["cert_chain_certs"] == 3

    bad, detail = check_structure(make_verdict("abcd1234", report_bytes=100, certs=1))
    assert not bad


@respx.mock
def test_verify_gateway_fresh_and_bound():
    captured = {}

    def handler(request):
        captured["nonce"] = request.url.params.get("nonce")
        return httpx.Response(200, json=make_verdict(captured["nonce"]))

    respx.get(ATT_URL).mock(side_effect=handler)
    # no go-sev-guest in the test env -> offline step is skipped, not passed
    res = verify_gateway(GATEWAY, run_offline=True)
    assert res.service_claimed_verified
    assert res.nonce_bound
    assert res.structure_ok
    assert res.offline_ran is False
    # in-process checks pass, but without the offline AMD check this is honest
    # about being fresh-and-well-formed rather than fully chain-verified
    assert res.trustworthy is True
    assert res.to_dict()["fully_verified_offline"] is False


@respx.mock
def test_verify_gateway_detects_nonce_mismatch():
    # server returns a report bound to a DIFFERENT (replayed) nonce
    respx.get(ATT_URL).mock(return_value=httpx.Response(200, json=make_verdict("staleNonce01")))
    res = verify_gateway(GATEWAY, nonce="freshNonce99", run_offline=False)
    assert res.nonce_bound is False
    assert res.trustworthy is False
