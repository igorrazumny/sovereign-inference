"""Customer-side attestation client.

The whole point of the gateway's attestation endpoint is that you do not have
to trust the service's ``verified`` boolean — you verify the silicon yourself.
This package does exactly that: it generates a fresh nonce, fetches the
gateway's attestation, confirms the nonce is bound into the hardware report,
checks the evidence bundle is well-formed, and (when AMD's ``go-sev-guest``
tool is installed) re-verifies the AMD certificate chain offline.

See ``docs/verify-it-yourself.md``.
"""

__version__ = "0.1.0"
