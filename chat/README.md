# Reference chat UI

A reference chat client for the `sovereign-inference` gateway (the
[`gateway/`](../src/sovereign_inference_gateway) at the root of this repository).
Plain HTML, CSS, and ES modules — no build step — so the interesting parts are
easy to read. It exercises the confidential-history subsystem end to end; the
sophistication is in the sovereign parts, not in a provider selector.

What it demonstrates:

- **An attested session, established in the browser.** On connect it fetches the
  gateway's SEV-SNP attestation and the enclave's X25519 public key, derives the
  user's key from the passphrase (PBKDF2, matching the gateway), and wraps that
  key to the *attested* enclave key using **real WebCrypto X25519 + HKDF +
  AES-GCM** — byte-compatible with the server's `attested_channel.py`. The key
  reaches the enclave and nowhere else. A trust panel shows the attestation
  state. See [`crypto.js`](crypto.js) and [`session.js`](session.js).
- **Encrypted history that follows you across VMs.** Turns are stored server-side
  as ciphertext via the gateway; the same passphrase reconstructs the same key on
  any device, so history is portable while the operator only ever sees ciphertext.
- **Semantic search over your encrypted history — in the enclave.** The search
  box calls `/v1/history/search`; embedding and ranking happen inside the
  enclave, and only ranked plaintext hits come back over the session.
- **A local at-rest cache** encrypted under a key derived from the DEK.

Files: [`crypto.js`](crypto.js) (key derivation, X25519 wrap, at-rest cache),
[`api.js`](api.js) (gateway calls), [`session.js`](session.js) (the attested-
channel handshake), [`app.js`](app.js) (UI).

## Run

Serve the static files, and run the gateway (see the repo root README):

```
python3 -m http.server 5173
# then open http://localhost:5173
```

Enter the backend URL, a user id, and a passphrase, then **Establish attested
session**. The `/v1/attestation` step only fully verifies on a real SEV-SNP CVM;
on a dev box the UI says so honestly and still demonstrates the flow.

## Scope, honestly

Requires a browser with WebCrypto **X25519** (current Chrome/Firefox/Safari). The
operator-blindness of the *inference and history* comes from the attested channel
and the enclave, not from the browser; the local at-rest cache protects only the
browser copy. This is a reference client, not a turnkey product — a production
design would add recovery, per-user session binding, and careful key lifecycle.

## License

MIT — see the repository `LICENSE`.
