# Threat model — what you still trust

Confidential computing removes a lot from the trust base, but not everything.
The honesty about what remains is part of the point: a sovereign system names
what still must be trusted and lets the customer verify the rest.

## What the hardware removes

- **The hypervisor and the cloud operator's direct access to memory.** SEV-SNP
  encrypts guest memory and CPU-register state with a per-VM key the hypervisor
  cannot read, re-established at each boot. The operator running the
  infrastructure cannot read the plaintext inside the enclave.

## What you still trust

- **The silicon vendor.** The attestation chain (VCEK → ASK → ARK) is rooted in
  AMD's keys. You verify that chain, but AMD operates the root and the microcode.
- **The physical layer.** Datacenter physical integrity, supply chain, and the
  absence of a physical adversary with lab access.
- **The maturity of TEE research.** Trusted-execution environments are an active
  research target. Two lines to design against specifically:
  - **Physical memory-bus interposition.** Work published in 2025 showed a
    low-cost DDR5 interposer can extract SEV-SNP / TDX attestation keys with
    physical access — folding back into "the physical layer" above, and a reason
    not to treat a TEE as a defense against a physical adversary.
  - **Attested-TLS relay attacks.** Formal analysis (2026) demonstrated relay
    and diversion attacks against several attested-TLS designs, some in
    production: a valid attestation captured on one channel replayed onto
    another. The mitigation is channel binding — bind the attestation to the
    specific transport session (e.g. via a TLS exporter), not treat it as a
    bearer token. See `design-attested-links.md`.

## Workload identity: the honest gap

The attestation here proves a genuine SEV-SNP environment bound to your nonce —
*platform* attestation. It does **not** pin the launch measurement, so it does
not by itself prove that the exact published code runs inside the enclave —
*workload* identity. Publishing reproducible build measurements, so a customer
can compare the measurement in the report against a known-good published value,
is the further layer. Keeping the measurement unpinned here also keeps the proof
chip-rooted and portable across SEV-SNP hosts; a production sovereign deployment
should add the measurement pin.

## The bottom line

The reduction in required trust is real and large — you no longer trust the
hypervisor, the operator's staff, or the service author — but it is not "trust
no one." The right posture is to state exactly who is still in the trusted base
and give the customer the means to verify the parts that can be verified,
against a root of trust the operator does not own.
