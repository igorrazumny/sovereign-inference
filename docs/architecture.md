# Architecture

The goal is *operator-blind* inference: the party running the infrastructure
cannot read the prompts or completions passing through it, and the customer can
**verify** that, against a root of trust the operator does not own.

## The boundary

```
client ──TLS──► L4 passthrough LB ──► ┌─────────── Confidential VM (AMD SEV-SNP) ───────────┐
                (ciphertext only)      │  nginx  ── TLS terminates HERE, inside the enclave   │
                                       │    │                                                 │
                                       │  gateway (FastAPI)  ── single + debate inference     │
                                       │    │                                                 │
                                       │  model-serving tier  ── open-weight models           │
                                       └─────────────────────────────────────────────────────┘
```

- **Memory and CPU-register state are hardware-encrypted** (SEV-SNP, per-VM key
  the hypervisor cannot read). Plaintext exists only inside the CPU package
  while it is being computed.
- **TLS terminates inside the enclave.** The load balancer is a Layer-4
  passthrough: it forwards encrypted TCP and never holds the TLS key. There is
  no L7 intermediary that sees plaintext.
- **The workload is attestable.** `GET /v1/attestation` returns a nonce-bound
  SEV-SNP report plus the AMD certificate chain, which a third party verifies
  offline. The verification is rooted in AMD's silicon, not in this service.

## Request path

```mermaid
sequenceDiagram
    participant C as Client
    participant LB as L4 passthrough LB
    participant N as nginx (in enclave)
    participant G as Gateway (FastAPI)
    participant M as Model-serving tier
    C->>LB: TLS (ciphertext)
    LB->>N: TCP forward (still ciphertext)
    N->>G: plaintext, inside the enclave only
    alt inference
        G->>M: panel calls (single or debate)
        M-->>G: completions
        G-->>C: synthesized answer
    else attestation
        C->>G: GET /v1/attestation?nonce
        G->>G: collect SEV-SNP report, verify AMD chain
        G-->>C: report + evidence (client re-verifies offline)
    end
```

## What is in this repository

**Working code** — real, tested, runnable:

- `src/sovereign_inference_gateway/` — the FastAPI gateway (`app.py`), the
  multi-model debate engine (`debate.py`), a pinned model registry
  (`registry.py`), a pluggable provider layer with retry/backoff and a mock
  (`providers.py`), typed configuration (`config.py`), structured logging +
  per-model metrics (`observability.py`), and the key-custody interfaces
  (`keycustody.py`).
- `src/sovereign_inference_client/` — the customer-side attestation verifier
  and its `verify-attestation` CLI. See `verify-it-yourself.md`.
- `attestation/snp-verifier/` — the Go SEV-SNP verifier; the load-bearing,
  third-party-verifiable piece.
- `tests/` — a pytest suite (registry, debate mechanics, provider retry, the
  API, config, key custody, and the client verifier), plus Go unit tests.
- `deploy/` — the confidential-VM deployment shape (TLS-in-enclave nginx, image,
  startup script). CI (`.github/workflows/ci.yml`) runs lint, type-check, and
  both test suites.

**Documented designs** (`docs/`) — the parts that make the boundary truly
end-to-end, described here as designs rather than shipped code, with typed
interfaces in `keycustody.py`:

- `design-key-custody.md` — keys the operator cannot read.
- `design-attested-links.md` — mutually attested internal links.
- `design-confidential-gpu.md` — extending the boundary to the GPUs.

The split is deliberate: the gateway, verifiable attestation, and debate are
real and runnable; the harder pieces (in-enclave key custody, attested internal
links, confidential-GPU serving) are the requirements you hit next, written up
so the next team starts from a worked example instead of a blank page.

## Why a debating panel

Sovereignty pushes you toward open-weight models you can run under your own
confidential boundary. A panel of several such models, cross-checking each other
and synthesized by a moderator, reduces errors — competitive with a single
frontier model on the tasks we measure. Encryption need not cost capability, and
it need not mean a single model.
