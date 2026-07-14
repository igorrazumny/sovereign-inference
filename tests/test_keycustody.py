from __future__ import annotations

from dataclasses import FrozenInstanceError

import pytest

from sovereign_inference_gateway.keycustody import (
    CustomerReleaseKeyCustody,
    EnclaveHeldKeyCustody,
    KeyCustody,
    KeyHandle,
)


@pytest.mark.parametrize("impl", [EnclaveHeldKeyCustody, CustomerReleaseKeyCustody])
def test_custody_is_a_documented_design_not_a_fake(impl):
    """The interfaces are real; the enclave-bound implementations are design
    targets and must fail loudly (NotImplementedError) rather than pretend."""
    custody = impl()
    assert isinstance(custody, KeyCustody)
    with pytest.raises(NotImplementedError) as g:
        custody.generate_boundary_key("edge-tls")
    assert "design-key-custody" in str(g.value)
    with pytest.raises(NotImplementedError):
        custody.release_for_use("edge-tls", "AAA=")


def test_key_handle_shape():
    h = KeyHandle(key_id="edge-tls", public_key_pem="-----BEGIN PUBLIC KEY-----")
    assert h.bound_attestation_b64 is None
    with pytest.raises(FrozenInstanceError):
        h.key_id = "x"  # type: ignore[misc]  # frozen
