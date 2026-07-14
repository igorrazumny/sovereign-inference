# Design: key custody

**Status: design, not implemented in this reference.**

## The problem

The gateway terminates TLS inside the enclave, which is the point — but the TLS
*private key* has to come from somewhere. The convenient path is the cloud's
managed secret store (Secret Manager, Key Vault, and so on): issue the cert
outside the enclave, drop the key in the store, have the VM read it at boot.

That path quietly breaks the whole guarantee. A key the cloud operator can read
is a key the operator can use — to terminate or impersonate your customers' TLS.
One convenient step makes the operator no longer blind. **You cannot outsource
the keys that guard a sovereign boundary to the party you are trying to be
sovereign from.**

## The target

1. **Enclave-held.** The private key is generated *inside* the attested enclave
   and never leaves it in plaintext. Nothing the operator's infrastructure can
   read is sufficient to use it. Anything persisted outside the enclave is, at
   most, ciphertext under a key the enclave controls.

2. **Attestation-bound.** The key's public half is bound into the enclave's
   SEV-SNP attestation, so a client (or an auditor) can confirm the terminating
   key belongs to a genuine, attested enclave — not to a key the operator
   minted.

3. **Customer-controlled release (strongest form).** The keys are released only
   against an attestation the *customer* accepts — for example a customer-run
   HSM or key-management service that hands over key material only when it sees a
   valid attestation for the expected workload. This puts the final control with
   the customer rather than the operator.

## Certificate issuance without exposing the key

Standard ACME flows generate the private key wherever the client runs. To keep
the key enclave-only:

- Generate the keypair inside the enclave.
- Produce the CSR inside the enclave; only the CSR (public key) leaves.
- The signed certificate returns; the private key never does.

## Where this reference stubs it

`deploy/entrypoint.sh` and `deploy/startup-script.sh` expect a cert + key at
`/etc/sovereign-certs` and mark the sourcing as `TODO`, with a pointer here. A
production implementation replaces that with in-enclave generation +
attestation-bound release. The interface the gateway needs is small (a cert and
key available to nginx at start); the substance is *where they come from*.
