# Design: confidential-GPU model serving

**Status: design, not implemented in this reference.**

The gateway in this repo runs inside a confidential CPU VM (SEV-SNP). To make
the *model serving* itself operator-blind, the GPUs must run in confidential
mode too, reached over the attested links of `design-attested-links.md`.

## The target

- **GPU host is a Confidential VM** (SEV-SNP), so plaintext that lands after TLS
  termination sits only in hardware-encrypted host memory.
- **GPU in confidential-computing mode** (NVIDIA CC): encrypted GPU memory (HBM)
  and an encrypted, integrity-protected CPU↔GPU link.
- **Attestation-gated routing:** the gateway verifies the GPU node's SEV-SNP +
  NVIDIA-CC attestation before sending any request data; no request routes to a
  node that is not an attested confidential node.

## The honest hardware limits (as of mid-2026)

Naming these matters, because they shape any sovereign-inference design:

- **Single-GPU serving encrypts cleanly.** For a model that fits on one GPU, the
  CPU↔GPU link is encrypted (NVIDIA CC), GPU memory is protected, and host memory
  is encrypted by the confidential VM. This is the clean case.
- **Multi-GPU over NVLink is not encrypted on today's shipping (Hopper)
  hardware.** NVLink carries plaintext between GPUs. NVIDIA's Blackwell
  generation introduces TEE-I/O to close this, but as far as we can find no cloud
  offering exposes encrypted multi-GPU serving in general availability yet.
- **Fully-encrypted multi-GPU today** therefore means routing collectives over
  the encrypted PCIe path (CPU-mediated) instead of NVLink — correct, but with a
  real throughput cost. Any claim of "fully encrypted inference" on a multi-GPU
  **NVLink** topology today deserves a follow-up question.

The practical consequence: a sovereign deployment either serves models that fit
on a single confidential GPU, or accepts the PCIe-routing cost for larger ones,
until encrypted-NVLink hardware is broadly available.
