"""Sovereign-inference gateway.

An AI inference gateway designed to run inside an AMD SEV-SNP Confidential VM:
it terminates TLS inside the enclave, exposes nonce-bound hardware attestation
that a third party can verify against the AMD certificate chain, and serves
single-model or multi-model *debate* inference over a pinned model registry.

The package is deliberately small and readable. The pieces that are working
code live here; the harder end-to-end pieces (enclave-held key custody,
mutually-attested internal links, confidential-GPU serving) are written up as
designs in ``docs/`` with typed interfaces in :mod:`keycustody`.
"""

__version__ = "0.1.0"
