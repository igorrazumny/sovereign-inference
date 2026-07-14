# sovereign-inference

A reference implementation of **operator-blind AI inference**: an inference
gateway that runs inside an AMD SEV-SNP Confidential VM, terminates TLS *inside*
the enclave, exposes a **third-party-verifiable attestation** endpoint, and runs
a **multi-model debate** across open-weight models.

The idea it exists to make concrete: for AI inference to be *sovereign*, it is
not enough for the data to be encrypted at rest and in transit and to sit in the
right jurisdiction. At the moment of inference the data is plaintext in some
machine's memory — so the questions that decide sovereignty are *who can read
that memory* and *can the customer verify the answer*. This gateway is built so
the operator cannot, and the customer can check.

It is drawn from the production system behind [coldvault.ai](https://coldvault.ai)
(architecture: [architecture.coldvault.ai](https://architecture.coldvault.ai);
multi-model benchmark: [benchmark.coldvault.ai](https://benchmark.coldvault.ai)),
but is a clean, self-contained reference — a starting point, not a turnkey
product. You bring your own cloud project, models, and operational judgment.

## What's here

**Confidential history + in-enclave search — the interesting part.** Persistent
conversation history that is stored centrally, shared across confidential VMs,
and semantically searchable, while the operator can read none of it. The user's
key is derived from their passphrase and delivered to the enclave only over an
*attested* X25519 channel; history and its embeddings are sealed
(AES-256-GCM) so the shared store holds ciphertext only; embeddings and search
run *inside* the enclave. This is the "hard once it's encrypted" subsystem the
whole reference exists to show — `src/sovereign_inference_gateway/history/`, with
the full key model and threat model in
[`docs/encrypted-history.md`](docs/encrypted-history.md).

**The rest of the working code — real, tested, runnable:**

- `src/sovereign_inference_gateway/` — the FastAPI gateway (`/health`,
  `/health/models`, `/v1/attestation`, `/v1/inference` single + debate, plus the
  session + `/v1/history*` endpoints above), the debate engine, a version-pinned
  model registry, a provider layer with retry/backoff and an in-process mock,
  typed config, and structured logging + per-model metrics. API reference in
  [`docs/api.md`](docs/api.md).
- `src/sovereign_inference_client/` — a customer-side verifier and the
  `verify-attestation` CLI that generates a fresh nonce, fetches the gateway's
  attestation, and re-checks it against AMD's chain. This is the whole thesis
  made runnable: [`docs/verify-it-yourself.md`](docs/verify-it-yourself.md).
- `attestation/snp-verifier/` — a standalone Go verifier that collects a
  nonce-bound SEV-SNP report and verifies the AMD chain (VCEK → ASK → ARK)
  locally, emitting evidence a third party re-checks offline. The load-bearing,
  verify-it-yourself piece.
- `tests/` — a pytest suite (envelope crypto + tamper rejection, the attested
  DEK wrap, encrypted store + cross-VM sharing, embeddings + semantic search, the
  history API, registry, debate mechanics, provider retry, config, key custody,
  the client verifier) plus Go unit tests. CI in
  [`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs lint, type-check,
  and both suites.
- `deploy/` — the confidential-VM deployment shape: a single image with nginx
  terminating TLS inside the enclave, plus a genericized startup script. The
  load balancer must be Layer-4 passthrough so it never sees plaintext.

**Documented designs** — the harder, end-to-end pieces, written up in `docs/`
with typed interfaces in `keycustody.py` rather than faked:

- [`design-key-custody.md`](docs/design-key-custody.md) — why you cannot use the
  cloud's managed key store for the boundary key, and the enclave-held /
  customer-released target.
- [`design-attested-links.md`](docs/design-attested-links.md) — mutually
  attested TLS on every internal hop.
- [`design-confidential-gpu.md`](docs/design-confidential-gpu.md) — extending the
  boundary to the GPUs, with the honest single-GPU-vs-NVLink limits.
- [`threat-model.md`](docs/threat-model.md) — what confidential computing does
  and does not remove from the trust base.

A reference chat UI that exercises the confidential-history subsystem —
establishing the attested session in the browser (real WebCrypto X25519 key
agreement), showing the attestation/trust state, and searching your encrypted
history in-enclave — lives in the [`chat/`](chat/) directory of this repository.

## Run it locally

```
make setup                    # venv + editable install (dev extras)
make test                     # lint + type-check are `make all`
make run                      # gateway on :8080 against the in-process mock provider
```

```
curl -s localhost:8080/health

curl -s localhost:8080/v1/inference -H 'content-type: application/json' -d '{
  "prompt": "Explain confidential computing in two sentences.",
  "mode": "debate",
  "revision_rounds": 1
}'
```

To serve real models, point `SOVEREIGN_MODEL_BASE_URL` at any OpenAI-compatible
endpoint (see [`.env.example`](.env.example)). The `/v1/attestation` endpoint
requires a real SEV-SNP CVM with `/dev/sev-guest`; see
[`docs/verify-it-yourself.md`](docs/verify-it-yourself.md) to verify a running
gateway from the outside.

## License

MIT — see `LICENSE`.
