// The sovereign session: the browser's side of the attested channel.
//
// connect() runs the whole handshake that makes the history operator-blind:
//
//   1. fetch a fresh SEV-SNP attestation and the enclave's X25519 public key;
//   2. fail-closed channel-binding check — report_data must commit to BOTH
//      the nonce and the enclave public key (see channel_binding.py);
//   3. derive the DEK from the passphrase (never sent anywhere);
//   4. wrap the DEK to the *bound* enclave key and open a session.
//
// If attestation is unavailable, unbound, or unverified, connect() THROWS.
// There is no soft-continue path that would let an operator-substituted key
// receive the DEK.

import { deriveDEK, wrapDEK, b64decode } from "./crypto.js";
import * as api from "./api.js";

// Must match Python channel_binding.CHANNEL_DOMAIN / Go channelDomain.
const CHANNEL_DOMAIN = "sovereign-inference/channel/v1";

function randomNonceHex(bytes = 16) {
  const b = crypto.getRandomValues(new Uint8Array(bytes));
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

function bytesToHex(bytes) {
  return Array.from(bytes, (x) => x.toString(16).padStart(2, "0")).join("");
}

function hexToBytes(hex) {
  if (hex.length % 2 !== 0) throw new Error("odd hex length");
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

async function sha256(bytes) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return new Uint8Array(digest);
}

/**
 * report_data = SHA-256(nonce || pubkey || domain) || pubkey
 * Returns true only if the hardware report commits to both.
 */
export async function checkChannelBinding(reportDataHex, nonce, enclavePubKeyB64) {
  if (!reportDataHex || !nonce || !enclavePubKeyB64) return false;
  let report, pubkey;
  try {
    report = hexToBytes(reportDataHex);
    pubkey = b64decode(enclavePubKeyB64);
  } catch {
    return false;
  }
  if (report.length !== 64 || pubkey.length !== 32) return false;
  if (!bytesEqual(report.subarray(32, 64), pubkey)) return false;

  const nonceBytes = new TextEncoder().encode(nonce);
  const domainBytes = new TextEncoder().encode(CHANNEL_DOMAIN);
  const preimage = new Uint8Array(nonceBytes.length + pubkey.length + domainBytes.length);
  preimage.set(nonceBytes, 0);
  preimage.set(pubkey, nonceBytes.length);
  preimage.set(domainBytes, nonceBytes.length + pubkey.length);
  const digest = await sha256(preimage);
  return bytesEqual(report.subarray(0, 32), digest);
}

function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export class SovereignSession {
  constructor(base, userId) {
    this.base = base.replace(/\/$/, "");
    this.userId = userId;
    this.token = null;
    this.dek = null;
    this.trust = null;
  }

  async connect(passphrase) {
    const nonce = randomNonceHex();

    let attestation;
    try {
      attestation = await api.getAttestation(this.base, nonce);
    } catch (e) {
      // Fail closed: no SEV-SNP path, no DEK wrap.
      throw new Error(
        `attestation unavailable — refusing to open session: ${e}. ` +
          "A production client never wraps a DEK without a verified channel-bound report."
      );
    }

    const enclave = await api.getEnclaveKey(this.base);
    const channelBound = await checkChannelBinding(
      attestation.report_data_hex,
      nonce,
      enclave.public_key
    );

    this.trust = {
      verified: attestation.verified === true,
      channelBound,
      measurementHex: attestation.measurement_hex || null,
      enclaveKey: enclave.public_key,
    };

    if (!this.trust.verified) {
      throw new Error(
        "attestation not verified — refusing to wrap DEK (fail-closed)"
      );
    }
    if (!channelBound) {
      throw new Error(
        "attestation does not bind the enclave public key to the nonce — " +
          "refusing to wrap DEK (possible key substitution)"
      );
    }

    this.dek = await deriveDEK(passphrase, this.userId);
    const wrapped = await wrapDEK(this.dek, enclave.public_key);
    const { session_token } = await api.createSession(this.base, this.userId, wrapped);
    this.token = session_token;
    this.trust.note =
      "attestation verified and channel-bound; DEK wrapped only to the bound enclave key";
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

export { b64decode };
