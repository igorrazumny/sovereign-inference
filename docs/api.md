# API reference

All responses are JSON. Every response carries an `X-Request-ID` header for
correlation. Interactive docs are served at `/docs` (Swagger) and `/redoc`.

## `GET /health`

Liveness. Never touches the model backend.

```json
{ "status": "ok", "service": "sovereign-inference-gateway", "version": "0.2.0" }
```

## `GET /v1/models`

Pinned model catalog (canonical name → provider + model id).

## `GET /v1/debate/defaults`

Default panel/moderator, style presets (`analysis`, `brainstorm`), and editable
instruction bodies.

## `GET /health/models`

In-memory per-model call statistics since process start.

```json
{
  "models": {
    "oss-large": { "calls": 12, "success_rate": 1.0,
                   "latency_s": { "p50": 0.8, "max": 1.9, "samples": 12 } }
  },
  "degraded": [],
  "status": "ok"
}
```

`status` is `degraded` if any model's success rate drops below 0.8.

## `GET /v1/attestation?nonce=<8..64 bytes>`

Returns a nonce-bound SEV-SNP attestation verdict for the enclave, verified
locally against the AMD certificate chain, with an `evidence` bundle a third
party re-checks offline. **Do not trust the `verified` field** — verify it
yourself (`docs/verify-it-yourself.md`).

- `200` — verified; body includes `report_data_hex` (begins with `hex(nonce)`),
  `measurement_hex`, `chip_id_hex`, TCB fields, and `evidence`
  (`attestation_proto_b64`, `report_b64`, `cert_chain_pem`).
- `422` — nonce missing or outside 8..64 bytes.
- `503` — attestation unavailable (not a SEV-SNP host, or the verifier is
  missing). Loud on purpose: a monitor must not read a broken enclave as healthy.

## `POST /v1/inference`

```jsonc
{
  "prompt": "Explain confidential computing in two sentences.",
  "system_prompt": "You are a helpful assistant.",  // optional
  "mode": "single",            // "single" | "debate"
  "model": "oss-large",        // single mode; defaults to the first default-panel model
  "panel": ["oss-large", "oss-reasoning", "oss-mixture"],  // debate mode; optional
  "moderator": "oss-frontier", // debate mode; optional; "none" skips synthesis
  "revision_rounds": 1,        // debate mode; 0..10; null → style default
  "debate_style": "analysis",  // "analysis" | "brainstorm"
  "return_individual": false,  // include per-panelist final positions
  "round_instructions": null,  // optional { "1": "...", "2": "..." }
  "moderator_instruction": null,
  "max_tokens": 4096
}
```

If `SOVEREIGN_API_KEY` is set, send `Authorization: Bearer <key>` (attestation
stays public).

**single** → `{ "mode": "single", "model", "response", "elapsed_s" }`

**debate** → `{ "mode": "debate", "response", "moderator", "panel",
"revision_rounds", "positions": [ { "model", "source_round", "response" } ],
"elapsed_s", ...telemetry }`

With `moderator: "none"` there is no `response` field; `individual_responses`
holds the final round.

Errors: `400` bad mode / unknown model / bad debate params / duplicate panel;
`401` missing/invalid API key; `422` request validation; `502` all panelists
failed / the moderator could not synthesize / the single model call failed.

## Confidential history

These endpoints are the operator-blind history subsystem
([`encrypted-history.md`](encrypted-history.md)). Plaintext exists only inside a
live session; the shared store holds ciphertext only.

### `GET /v1/enclave-key`

The enclave's ephemeral X25519 public key (base64). Bind it into a fresh
`/v1/attestation` (`report_data`) and verify it there before wrapping a key to
it — otherwise the key could be the operator's.

```json
{ "public_key": "<base64 32-byte X25519>", "algorithm": "X25519", "note": "..." }
```

### `POST /v1/session`

Establish an attested session by handing over a DEK wrapped to the enclave key.

```jsonc
{
  "user_id": "alice",
  "wrapped_dek": { "client_public_key": "<b64>", "nonce": "<b64>", "ciphertext": "<b64>" }
}
```

→ `{ "session_token": "<opaque>", "expires_in": 3600.0 }`. `400` if the wrap does
not unwrap to this enclave. The DEK lives only in enclave memory for the
session; it is never persisted or logged.

### `POST /v1/history` — header `X-Session-Token`

Store one turn. The gateway embeds the text in-enclave and seals both the turn
and its vector under the session DEK.

```jsonc
{ "role": "user", "text": "…", "record_id": "optional; server assigns one" }
```

→ `{ "record_id": "<hex>", "stored": true }`. `401` without a valid session.

### `GET /v1/history` — header `X-Session-Token`

→ `{ "turns": [ { "record_id", "role", "text", "ts" } ], "count": N }`, opened
in-enclave. `401` without a valid session.

### `POST /v1/history/search` — header `X-Session-Token`

Semantic search over the user's encrypted history, run entirely in-enclave.

```jsonc
{ "query": "encrypted VM memory", "k": 5 }
```

→ `{ "query", "hits": [ { "record_id", "score", "role", "text" } ] }`. `401`
without a valid session.
