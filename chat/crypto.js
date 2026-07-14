// Client-side cryptography for the sovereign chat.
//
// Everything sensitive is derived and wrapped in the browser with the WebCrypto
// API. Two jobs:
//
//   1. Derive the user's Data Encryption Key (DEK) from the passphrase, the same
//      way the gateway would (PBKDF2-HMAC-SHA256, matching history/crypto.py), so
//      the same passphrase reconstructs the same key on any device.
//   2. Wrap that DEK to the enclave's *attested* X25519 public key (ECDH + HKDF +
//      AES-256-GCM), byte-compatible with history/attested_channel.py, so the key
//      reaches the enclave and nowhere else.
//
// It also encrypts the local at-rest cache. Note the scope honestly: the local
// cache encryption protects the browser copy; the server-side operator-blindness
// comes from the attested channel + the enclave, not from this file.

const PBKDF2_ITERATIONS = 600000; // must match history/crypto.py
const WRAP_INFO = new TextEncoder().encode("sovereign-inference/dek-wrap/v1");
const WRAP_AAD = new TextEncoder().encode("sovereign-inference/dek-wrap/v1");

export function b64encode(bytes) {
  let s = "";
  const arr = new Uint8Array(bytes);
  for (let i = 0; i < arr.length; i++) s += String.fromCharCode(arr[i]);
  return btoa(s);
}

export function b64decode(str) {
  const bin = atob(str);
  const arr = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
  return arr;
}

// Per-user, non-secret salt derived deterministically from the user id, so the
// DEK is portable across devices without a server round-trip.
async function userSalt(userId) {
  const material = new TextEncoder().encode("sovereign-inference-user:" + userId);
  return new Uint8Array(await crypto.subtle.digest("SHA-256", material));
}

// Derive the raw 32-byte DEK from (passphrase, userId). Mirrors derive_dek().
export async function deriveDEK(passphrase, userId) {
  const salt = await userSalt(userId);
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(passphrase),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: PBKDF2_ITERATIONS },
    keyMaterial,
    256,
  );
  return new Uint8Array(bits);
}

// Wrap the DEK to the enclave's attested X25519 public key.
// Byte-compatible with attested_channel.wrap_dek(): salt = clientPub||enclavePub,
// HKDF-SHA256 -> AES-256-GCM(nonce = 12 random, aad = WRAP_AAD). Requires a
// browser with WebCrypto X25519 (current Chrome/Firefox/Safari).
export async function wrapDEK(dek, enclavePubB64) {
  const enclavePub = b64decode(enclavePubB64);
  const enclaveKey = await crypto.subtle.importKey("raw", enclavePub, { name: "X25519" }, false, []);
  const ephemeral = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  const clientPub = new Uint8Array(await crypto.subtle.exportKey("raw", ephemeral.publicKey));

  const sharedBits = await crypto.subtle.deriveBits(
    { name: "X25519", public: enclaveKey }, ephemeral.privateKey, 256,
  );
  const hkdfKey = await crypto.subtle.importKey("raw", sharedBits, "HKDF", false, ["deriveBits"]);
  const salt = new Uint8Array(clientPub.length + enclavePub.length);
  salt.set(clientPub, 0);
  salt.set(enclavePub, clientPub.length);
  const wrapKeyBits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt, info: WRAP_INFO }, hkdfKey, 256,
  );
  const wrapKey = await crypto.subtle.importKey("raw", wrapKeyBits, { name: "AES-GCM" }, false, [
    "encrypt",
  ]);

  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: WRAP_AAD }, wrapKey, dek),
  );
  return {
    client_public_key: b64encode(clientPub),
    nonce: b64encode(nonce),
    ciphertext: b64encode(ct),
  };
}

// --- At-rest local cache encryption (protects the browser copy only) ---

async function atRestKey(dek) {
  // Separate the local-cache key from the DEK by a fixed label, so the raw DEK
  // is never used directly as an at-rest key.
  const hkdfKey = await crypto.subtle.importKey("raw", dek, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0),
      info: new TextEncoder().encode("sovereign-inference/local-cache/v1"),
    },
    hkdfKey, 256,
  );
  return crypto.subtle.importKey("raw", new Uint8Array(bits), { name: "AES-GCM" }, false, [
    "encrypt", "decrypt",
  ]);
}

export async function encryptLocal(dek, obj) {
  const key = await atRestKey(dek);
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const data = new TextEncoder().encode(JSON.stringify(obj));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, key, data));
  return { nonce: b64encode(nonce), ciphertext: b64encode(ct) };
}

export async function decryptLocal(dek, blob) {
  const key = await atRestKey(dek);
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: b64decode(blob.nonce) }, key, b64decode(blob.ciphertext),
  );
  return JSON.parse(new TextDecoder().decode(pt));
}
