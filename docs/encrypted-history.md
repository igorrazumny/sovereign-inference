# Confidential history, shared across VMs, searchable in the enclave

Multi-provider routing is easy. The hard part of a *sovereign* assistant is the
part that only gets hard once everything is encrypted: giving a user persistent
conversation history — stored centrally, available on any node, semantically
searchable — while the operator who runs the service can read **none** of it.

This is where the confidential-computing boundary earns its keep, and it is the
most instructive subsystem in this repository. The code is under
`src/sovereign_inference_gateway/history/`.

## The guarantee

For a given user, the following are readable only inside the attested SEV-SNP
enclave and by the user who holds the passphrase:

- the message history,
- the embedding vectors derived from it,
- and search queries against it.

They are never readable by the cloud operator — not in the store, not in
transit, not in host memory — even though history is stored centrally and served
from any VM in the fleet.

## The pieces

| File | Role |
| --- | --- |
| `crypto.py` | AES-256-GCM envelope encryption under a per-user Data Encryption Key (DEK); per-record nonces; AAD binds each blob to `(user, record, kind)`. |
| `attested_channel.py` | X25519 + HKDF + AES-GCM wrap of the DEK to the enclave's *attested* ephemeral key. |
| `store.py` | Sealed-blob storage over a pluggable, ciphertext-only shared backend (in-memory + filesystem). |
| `embeddings.py` | In-enclave embedding of decrypted text (a deterministic reference embedder, and an OpenAI-compatible one). |
| `search.py` | In-enclave cosine top-k over decrypted vectors. |
| `session.py` | The only place a live DEK exists — in enclave memory, per session, never persisted. |
| `api.py` | The session-scoped endpoints. |

## The key model

Everything hangs on one question: **how does the enclave get the user's key
without the operator getting it too?**

1. **The DEK is the user's.** It is derived on the client from the passphrase
   (`derive_dek`, PBKDF2-HMAC-SHA256), deterministic in `(passphrase, user_id)`,
   so the same passphrase reconstructs the same key on any device. It is never
   sent anywhere in the clear.
2. **The enclave publishes an attested key.** At boot the enclave generates an
   ephemeral X25519 key pair. Every `GET /v1/attestation?nonce=…` embeds a
   **channel binding** into SEV-SNP `report_data`:
   `SHA-256(nonce || pubkey || domain) || pubkey` (see
   `src/sovereign_inference_gateway/channel_binding.py`). A client fetches the
   attestation *and* the public key, verifies the report against AMD's chain
   (`attestation/snp-verifier`), confirms the binding, and **refuses to wrap a
   DEK** if either check fails (fail-closed). That is what stops the operator
   from substituting their own key on `/v1/enclave-key`.
3. **The client wraps the DEK to that key.** ECDH to the attested key, HKDF to an
   AES key, AES-256-GCM over the DEK (`wrap_dek`). Only the holder of the
   enclave private key can unwrap it.
4. **The enclave unwraps and holds it transiently.** `unwrap_dek` runs inside the
   enclave; the DEK lives only in enclave memory, bound to a session token, and
   is never persisted or logged.

Because SEV-SNP keeps enclave memory encrypted from the host, and because the
DEK was wrapped to a key the client *verified* is enclave-resident, the operator
can run and scale the service without ever being able to unwrap or read the DEK
— and therefore without ever reading history, embeddings, or queries.

## Data flow

```mermaid
sequenceDiagram
    participant C as Client (browser)
    participant O as Operator / shared store
    participant E as Enclave (SEV-SNP)

    C->>E: GET /v1/attestation + /v1/enclave-key
    E-->>C: SEV-SNP report (enclave X25519 pubkey bound in report_data)
    Note over C: verify report vs AMD chain; confirm key is bound
    C->>C: DEK = PBKDF2(passphrase, user_id)
    C->>E: POST /v1/session { wrapped_dek = X25519-wrap(DEK -> attested key) }
    Note over E: unwrap DEK in enclave memory; bind to session token
    E-->>C: session_token

    C->>E: POST /v1/history { turn } (X-Session-Token)
    Note over E: embed in-enclave, seal turn + vector under DEK
    E->>O: store SealedBlobs (ciphertext only)

    C->>E: POST /v1/history/search { query }
    E->>O: read SealedBlobs
    Note over E: decrypt in-enclave, embed query, cosine top-k
    E-->>C: ranked plaintext hits (over the attested session)
    Note over O: the operator saw only ciphertext throughout
```

## Cross-VM sharing

The store is the shared substrate — a database, object store, or filesystem
every VM can reach. It holds only `SealedBlob` ciphertext, so backing it up or
migrating it leaks nothing. Any enclave that has received the user's DEK over the
attested channel can serve that user from the shared store; two `HistoryStore`
instances over one backend in the tests model exactly this (VM A writes, VM B
reads — but only with the DEK).

## In-enclave embeddings and search

Embeddings are computed from decrypted text, so they are computed **inside** the
enclave and then sealed like the messages — a raw vector leaks a great deal
about its source text, so vectors never rest in plaintext. Search decrypts the
user's vectors in-enclave, embeds the query in-enclave, ranks by cosine
similarity, opens the top-k records in-enclave, and returns them over the
attested session. The operator observes a request and a response, both
ciphertext on the wire; query, vectors, and messages are plaintext only in
encrypted enclave memory.

## Threat model, honestly

- **What this removes from the operator's reach:** message content, embeddings,
  and queries at rest, in transit, and in host memory.
- **What you still trust:** AMD's silicon and the SEV-SNP guarantees (via a
  certificate chain you verify but AMD operates), the physical layer, and the
  maturity of TEE research (see [`threat-model.md`](threat-model.md)).
- **The layer still being built industry-wide:** *workload identity* — proving
  the exact published enclave code is what unwrapped your DEK, not just that a
  genuine SEV-SNP enclave did. The attestation here proves the platform and binds
  the enclave key; pinning a reproducible measurement of the code is the further
  step discussed in the threat model. This reference is explicit about that line.
- **Passphrase custody** is the user's: lose it and the history is
  unrecoverable, by design. A production system layers recovery (e.g. a second
  factor, escrow the user controls) on top without weakening the operator-blind
  property.
