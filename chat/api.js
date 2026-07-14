// Thin wrappers over the gateway HTTP API. No state; callers pass the base URL
// and (where needed) the session token.

async function jsonOrThrow(resp) {
  if (!resp.ok) {
    let detail = resp.statusText;
    try {
      detail = (await resp.json()).detail || detail;
    } catch {
      /* non-JSON error body */
    }
    throw new Error(`${resp.status}: ${detail}`);
  }
  return resp.json();
}

export async function getAttestation(base, nonce) {
  return jsonOrThrow(await fetch(`${base}/v1/attestation?nonce=${encodeURIComponent(nonce)}`));
}

export async function getEnclaveKey(base) {
  return jsonOrThrow(await fetch(`${base}/v1/enclave-key`));
}

export async function createSession(base, userId, wrappedDek) {
  return jsonOrThrow(
    await fetch(`${base}/v1/session`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ user_id: userId, wrapped_dek: wrappedDek }),
    }),
  );
}

export async function storeTurn(base, token, role, text) {
  return jsonOrThrow(
    await fetch(`${base}/v1/history`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-session-token": token },
      body: JSON.stringify({ role, text }),
    }),
  );
}

export async function listHistory(base, token) {
  return jsonOrThrow(
    await fetch(`${base}/v1/history`, { headers: { "x-session-token": token } }),
  );
}

export async function searchHistory(base, token, query, k = 5) {
  return jsonOrThrow(
    await fetch(`${base}/v1/history/search`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-session-token": token },
      body: JSON.stringify({ query, k }),
    }),
  );
}

export async function infer(base, body) {
  return jsonOrThrow(
    await fetch(`${base}/v1/inference`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    }),
  );
}
