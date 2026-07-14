# Verify it yourself

The gateway's operator-blindness claim is only worth as much as your ability to
check it. The point of the attestation endpoint is that you do **not** have to
trust the service's `verified` boolean — you verify the silicon against a root
of trust the operator does not own (AMD's certificate chain).

The `verify-attestation` client (`src/sovereign_inference_client`) does this end
to end.

## Run it

```
pip install -e .
verify-attestation https://your-gateway.example
```

```
gateway:            https://your-gateway.example
service verified:   True
nonce bound:        True
evidence well-formed:True  {'proto_bytes': 4096, 'report_bytes': 1184, 'cert_chain_certs': 3}
offline AMD check:  True  (ok)
TRUSTWORTHY:        True
```

Exit code is `0` only if every check that ran passed. Use `--require-offline` to
fail unless the AMD chain re-verification actually ran.

## What it checks, and what each check proves

1. **Nonce binding.** The client generates a fresh random nonce, sends it, and
   confirms the returned hardware report commits to *that* nonce in its
   `report_data`. This defeats replay: a captured old report will not match.
   *(In-process, always runs.)*

2. **Evidence well-formedness.** The SEV-SNP report is exactly 1184 bytes and the
   AMD chain (VCEK + ASK + ARK) is present. *(In-process, always runs.)*

3. **Offline chain re-verification.** If AMD's
   [`go-sev-guest`](https://github.com/google/go-sev-guest) tool is installed,
   the client runs `go-sev-guest check -inform proto` on the returned proto. The
   tool rebuilds VCEK → ASK → ARK from AMD's roots **embedded in the tool** (not
   taken from the bundle the server sent) and validates the report signature.
   This is the step that roots trust in AMD rather than in the service. If the
   tool is not installed, the client reports the step as **skipped** — never
   silently passed — and `fully_verified_offline` is `false`.

Install the tool to get the strongest guarantee:

```
go install github.com/google/go-sev-guest/tools/check@latest   # provides `check`
# or build the `go-sev-guest` CLI from that repo
```

## What is still trusted

Even with all three checks green, the trust base is not empty — see
`threat-model.md`. In short: you trust AMD's silicon and microcode (whose chain
you verified), the physical integrity of the datacenter, and the maturity of
TEE side-channel research. What you no longer trust is the hypervisor, the cloud
operator's staff, or this service's own word about itself.

One honest gap this reference does not yet close: **workload identity.**
Attestation here proves a genuine SEV-SNP enclave bound to your nonce; it does
not yet prove the exact *code* running inside is the published build. That is the
harder next layer (reproducible measurements pinned in `validate`), called out
in the verifier source and `threat-model.md`.
