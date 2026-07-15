# Software availability statement

**Artifact:** [github.com/igorrazumny/sovereign-inference](https://github.com/igorrazumny/sovereign-inference)  
**License:** MIT  
**Language / runtime:** Python ≥ 3.11, optional Go verifier for SEV-SNP  

This repository is the **public reference implementation** accompanying the article
*Sovereign Compute Has Arrived. Sovereign Inference Is Next.* It is a polished,
self-contained gateway derived from the production architecture used at
[coldvault.ai](https://coldvault.ai), stripped of fleet/product-specific wiring,
and intended to be runnable by a third party.

## What is implemented and tested

| Capability | Status | How to verify |
|------------|--------|----------------|
| Multi-model debate (round 1 + revision + moderator; analysis/brainstorm styles; moderator `none`) | Implemented | `make test`; `POST /v1/inference` mode=`debate` |
| Multi-provider model routing (Anthropic, OpenAI, Gemini OpenAPI, xAI, Moonshot, DashScope, generic OpenAI-compatible) | Implemented | set provider API keys; `GET /v1/models` |
| Optional API-key auth | Implemented | `SOVEREIGN_API_KEY` |
| Confidential history + attested DEK channel (X25519 key bound into SEV-SNP `report_data`; fail-closed client) | Implemented | `tests/test_channel_binding.py`, `tests/test_history_*` |
| Offline AMD chain verification tooling | Implemented | `attestation/snp-verifier/`, `docs/verify-it-yourself.md` |
| Optional workload measurement pin | Implemented | `SOVEREIGN_EXPECTED_MEASUREMENT_HEX` |
| L4 TLS-in-enclave deploy shape | Documented + image | `deploy/` |

## What remains design / not claimed as done

* Enclave-held edge TLS private key (vs cloud secret store) — see `docs/design-key-custody.md`
* Mutually attested interior hops (gateway ↔ model hosts) — see `docs/design-attested-links.md`
* Confidential multi-GPU serving / NVLink limits — see `docs/design-confidential-gpu.md`

The article presents this repository as a **working but imperfect instance** of the
architecture, not as a claim that every hop is operator-blind in every deployment.

## Reproduce locally

```bash
git clone https://github.com/igorrazumny/sovereign-inference.git
cd sovereign-inference
make setup
make test
make run   # mock provider on :8080
```

```bash
curl -s localhost:8080/health
curl -s localhost:8080/v1/models | head
curl -s localhost:8080/v1/inference -H 'content-type: application/json' -d '{
  "prompt": "Explain confidential computing in two sentences.",
  "mode": "debate",
  "revision_rounds": 1,
  "return_individual": true
}'
```

Docker (lab, not SEV-SNP):

```bash
docker compose -f deploy/docker-compose.yml up --build
```

Hardware attestation requires an AMD SEV-SNP Confidential VM with `/dev/sev-guest`
and the Go `snp-verifier` binary; see `docs/verify-it-yourself.md`.

## Citation / deposit

For journal submission, deposit a tagged release (or `git archive`) of this
repository on Zenodo and cite the resulting DOI. Do **not** include any private
publication-planning files from the article repository.

## Contact

Igor Razumny — correspondence email as stated on the manuscript title page.
