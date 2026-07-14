# Design: attested internal links

**Status: design, not implemented in this reference.**

## The problem

Encrypting the front door is not enough. Once a request is inside the sovereign
system, it moves between components — the client-facing gateway, the
orchestration/debate layer, and the tier that actually serves the models. Every
one of those internal hops is a path into the boundary. If any of them runs over
a plain connection, or trusts its peer without proof, the interior becomes the
soft place an attacker or an operator reaches for.

In this reference the gateway reaches the model-serving tier over a plain
`base_url` (see `gateway/providers.py`) so it runs anywhere. That is the exact
hop this document exists to harden.

## The target: mutually attested TLS (aTLS)

Every internal link is a mutually attested TLS channel:

1. **Both ends generate their keypair inside their own enclave** and bind the
   public key into their SEV-SNP (and, for the GPU tier, NVIDIA-CC) attestation.
2. **The handshake verifies the peer's attestation before trusting its
   certificate** — so the gateway will not send a request to a model node it has
   not first confirmed, by attestation, to be a genuine confidential node, and
   vice versa. Fail closed: no valid attestation, no data.
3. **Bind the attestation to the transport session** (channel binding, e.g. via
   a TLS exporter) rather than treating it as a bearer token — so a valid
   attestation captured from one channel cannot be relayed onto another. This
   directly addresses published relay attacks against attested-TLS designs (see
   `threat-model.md`).

The result: a compromised or impersonated management/serving component cannot
insert itself into the data path, because it cannot produce a valid, channel-
bound attestation for the expected workload.

## Relationship to the front door

This is the same principle as `design-key-custody.md`, applied to the interior:
keys enclave-held, peers verified by attestation. End-to-end sovereignty means
the whole interior is sovereign, not just the edge.
