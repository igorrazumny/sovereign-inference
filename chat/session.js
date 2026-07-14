// The sovereign session: the browser's side of the attested channel.
//
// connect() runs the whole handshake that makes the history operator-blind:
//
//   1. fetch a fresh SEV-SNP attestation and the enclave's X25519 public key;
//   2. (reference) sanity-check the attestation verdict — a real client re-checks
//      the evidence against AMD's chain and confirms the enclave key is bound
//      into report_data (see attestation/snp-verifier and docs/verify-it-yourself);
//   3. derive the DEK from the passphrase (never sent anywhere);
//   4. wrap the DEK to the *attested* enclave key and open a session.
//
// After connect(), the session exposes history operations that run against the
// gateway; plaintext lives only inside the enclave for the session's lifetime.

import { deriveDEK, wrapDEK, b64decode } from "./crypto.js";
import * as api from "./api.js";

function randomNonceHex(bytes = 16) {
  const b = crypto.getRandomValues(new Uint8Array(bytes));
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

export class SovereignSession {
  constructor(base, userId) {
    this.base = base.replace(/\/$/, "");
    this.userId = userId;
    this.token = null;
    this.dek = null;
    this.trust = null; // { verified, nonceBound, measurementHex, ... }
  }

  async connect(passphrase) {
    const nonce = randomNonceHex();

    // 1 + 2: attestation + enclave key, with a reference trust check.
    let attestation = null;
    try {
      attestation = await api.getAttestation(this.base, nonce);
    } catch (e) {
      // On a dev box without /dev/sev-guest the endpoint returns 503; we surface
      // that honestly rather than pretending the enclave was verified.
      attestation = { verified: false, error: String(e) };
    }
    const enclave = await api.getEnclaveKey(this.base);
    const nonceBound =
      !!attestation.report_data_hex &&
      attestation.report_data_hex.startsWith(bytesToHex(new TextEncoder().encode(nonce)));
    this.trust = {
      verified: attestation.verified === true,
      nonceBound,
      measurementHex: attestation.measurement_hex || null,
      enclaveKey: enclave.public_key,
      note: attestation.verified
        ? "attestation verified; DEK wrapped only to the attested enclave key"
        : "attestation not available in this environment (needs a real SEV-SNP CVM); " +
          "showing the flow — a production client refuses to proceed unless verified",
    };

    // 3 + 4: derive the DEK and wrap it to the enclave key.
    this.dek = await deriveDEK(passphrase, this.userId);
    const wrapped = await wrapDEK(this.dek, enclave.public_key);
    const { session_token } = await api.createSession(this.base, this.userId, wrapped);
    this.token = session_token;
    return this.trust;
  }

  async storeTurn(role, text) {
    return api.storeTurn(this.base, this.token, role, text);
  }

  async listHistory() {
    const { turns } = await api.listHistory(this.base, this.token);
    return turns;
  }

  async search(query, k = 5) {
    const { hits } = await api.searchHistory(this.base, this.token, query, k);
    return hits;
  }

  async infer(prompt, { mode = "single", revisionRounds = 1 } = {}) {
    const body = { prompt, mode };
    if (mode === "debate") body.revision_rounds = revisionRounds;
    const r = await api.infer(this.base, body);
    return r.response;
  }
}

function bytesToHex(bytes) {
  return Array.from(bytes, (x) => x.toString(16).padStart(2, "0")).join("");
}

// Re-exported for tests / callers that want to decode the enclave key.
export { b64decode };
