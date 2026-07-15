# sovereign-inference

A **working reference implementation** of **operator-blind AI inference**: an
inference gateway that runs inside an AMD SEV-SNP Confidential VM, terminates
TLS *inside* the enclave, exposes a **third-party-verifiable attestation**
endpoint, runs a **production-shaped multi-model debate**, and ships
**confidential history** with an attested key channel.

The idea it exists to make concrete: for AI inference to be *sovereign*, it is
not enough for the data to be encrypted at rest and in transit and to sit in the
right jurisdiction. At the moment of inference the data is plaintext in some
machine's memory — so the questions that decide sovereignty are *who can read
that memory* and *can the customer verify the answer*. This gateway is built so
the operator cannot, and the customer can check.

It is a polished, public subset of the architecture behind
[coldvault.ai](https://coldvault.ai)
([architecture.coldvault.ai](https://architecture.coldvault.ai);
[benchmark.coldvault.ai](https://benchmark.coldvault.ai)) — **not** a claim that
every production hop is finished, and **not** a dump of fleet internals. You
bring your own cloud project, API keys or open-weight cluster, and operational
judgment.

See [SOFTWARE_AVAILABILITY.md](SOFTWARE_AVAILABILITY.md) for the formal
availability statement suitable for journal / Zenodo deposit.

## What's here (v0.2)

### Working, tested code

| Component | What it does |
|-----------|----------------|
| **Debate engine** | Round 1 independent answers → R revision rounds with anonymized peer cross-exposure → moderator synthesis. Styles: `analysis`, `brainstorm`. `moderator: "none"` returns positions only. Parameterized instructions (platform REQ-058 shape). |
| **Multi-provider routing** | Anthropic Messages API, OpenAI, Gemini OpenAPI, xAI, Moonshot, DashScope, RedPill, plus generic OpenAI-compatible for self-hosted open weights. |
| **Pinned registry** | Canonical names (`anthropic-opus`, `openai-gpt`, `oss-large`, …) map to **pinned** model ids — never `latest`. |
| **Attestation** | Nonce-bound SEV-SNP report; enclave X25519 public key bound into `report_data`; optional measurement pin; offline AMD chain tooling. |
| **Confidential history** | Passphrase-derived DEK over attested channel; sealed store; in-enclave search. |
| **Optional API key** | `SOVEREIGN_API_KEY` protects `/v1/*` except attestation. |
| **Deploy** | Docker image + L4 TLS-in-enclave shape; `docker compose` for lab; CVM startup sketch. |

### Documented designs (not claimed done)

- [`docs/design-key-custody.md`](docs/design-key-custody.md) — enclave-held edge key
- [`docs/design-attested-links.md`](docs/design-attested-links.md) — interior aTLS
- [`docs/design-confidential-gpu.md`](docs/design-confidential-gpu.md) — GPU TEEs / NVLink honesty
- [`docs/threat-model.md`](docs/threat-model.md)

A reference chat UI for the history path lives in [`chat/`](chat/).

## Quick start

```bash
make setup
make test
make run          # mock provider on :8080
```

```bash
curl -s localhost:8080/health
curl -s localhost:8080/v1/models | head
curl -s localhost:8080/v1/debate/defaults | head

curl -s localhost:8080/v1/inference -H 'content-type: application/json' -d '{
  "prompt": "Explain confidential computing in two sentences.",
  "mode": "debate",
  "revision_rounds": 1,
  "return_individual": true
}'
```

### Real providers (disable mock)

```bash
export SOVEREIGN_USE_MOCK_PROVIDER=false
export ANTHROPIC_API_KEY=...
export OPENAI_API_KEY=...
export GOOGLE_API_KEY=...
export XAI_API_KEY=...
# optional: MOONSHOT_API_KEY, DASHSCOPE_API_KEY

curl -s localhost:8080/v1/inference -H 'content-type: application/json' -d '{
  "prompt": "Should sovereign cloud customers demand customer-verifiable attestation for managed inference?",
  "mode": "debate",
  "panel": ["anthropic-opus", "openai-gpt", "google-gemini"],
  "moderator": "xai-grok",
  "debate_style": "analysis",
  "revision_rounds": 1
}'
```

### Open-weight cluster

```bash
export SOVEREIGN_USE_MOCK_PROVIDER=false
export SOVEREIGN_MODEL_BASE_URL=https://your-vllm.example
export SOVEREIGN_MODEL_API_KEY=optional
# panel defaults to oss-large / oss-reasoning / oss-mixture / oss-frontier
```

### Docker (lab)

```bash
docker compose -f deploy/docker-compose.yml up --build
```

### Confidential VM

See [`deploy/README.md`](deploy/README.md). Load balancer must be **L4 passthrough**;
TLS terminates in-guest. Verify attestation with
[`docs/verify-it-yourself.md`](docs/verify-it-yourself.md).

## API surface

| Method | Path | Notes |
|--------|------|--------|
| GET | `/health` | liveness |
| GET | `/health/models` | call metrics |
| GET | `/v1/models` | pinned catalog |
| GET | `/v1/debate/defaults` | style presets |
| GET | `/v1/attestation?nonce=` | public; channel-bound SNP |
| POST | `/v1/inference` | `mode=single\|debate` |
| * | `/v1/session`, `/v1/history*` | confidential history |

Full shapes: [`docs/api.md`](docs/api.md).

## License

MIT — see `LICENSE`.
