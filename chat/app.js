// Sovereign chat UI.
//
// Establishes an attested session (session.js), then drives chat, server-side
// encrypted history, and in-enclave semantic search through it. The history
// shown here is loaded from the gateway — decrypted inside the enclave for the
// session and returned over the attested channel — which is why the same
// history appears on any device that unlocks with the same passphrase.

import { SovereignSession } from "./session.js";

const el = (id) => document.getElementById(id);
let session = null;
let turns = []; // [{ role, text, record_id? }]

function render() {
  const log = el("log");
  log.innerHTML = "";
  for (const m of turns) {
    const div = document.createElement("div");
    div.className = "msg " + m.role;
    div.textContent = m.text;
    log.appendChild(div);
  }
  log.scrollTop = log.scrollHeight;
}

function renderTrust(trust) {
  const box = el("trust");
  box.classList.toggle("ok", trust.verified);
  box.classList.toggle("warn", !trust.verified);
  const bits = [];
  bits.push(trust.verified ? "✓ genuine SEV-SNP enclave (attested)" : "⚠ enclave not attested here");
  if (trust.nonceBound) bits.push("✓ attestation bound to a fresh nonce");
  if (trust.measurementHex) {
    bits.push(`measurement ${trust.measurementHex.slice(0, 16)}…`);
  }
  bits.push(trust.note);
  box.innerHTML = bits.map((b) => `<span>${b}</span>`).join("");
}

async function connect() {
  const base = el("backend").value.trim();
  const userId = el("userid").value.trim();
  const passphrase = el("passphrase").value;
  if (!base || !userId || !passphrase) return;

  el("connect").disabled = true;
  el("lockstatus").textContent = "Fetching attestation, deriving your key, opening a session…";
  try {
    session = new SovereignSession(base, userId);
    const trust = await session.connect(passphrase);
    turns = await session.listHistory();
    el("lock").classList.add("hidden");
    el("app").classList.remove("hidden");
    renderTrust(trust);
    render();
  } catch (e) {
    el("lockstatus").textContent = `Could not connect: ${e}`;
  } finally {
    el("connect").disabled = false;
  }
}

async function send() {
  const input = el("input");
  const prompt = input.value.trim();
  if (!prompt || !session) return;
  input.value = "";

  turns.push({ role: "user", text: prompt });
  render();
  await session.storeTurn("user", prompt).catch(() => {});

  el("send").disabled = true;
  try {
    const mode = el("mode").value;
    const text = await session.infer(prompt, { mode, revisionRounds: 1 });
    turns.push({ role: "assistant", text });
    await session.storeTurn("assistant", text).catch(() => {});
  } catch (e) {
    turns.push({ role: "assistant", text: `[error] ${e}` });
  } finally {
    el("send").disabled = false;
    render();
  }
}

async function search() {
  const q = el("query").value.trim();
  const box = el("results");
  if (!q || !session) return;
  box.classList.remove("hidden");
  box.innerHTML = "<div class='muted'>Searching your encrypted history in-enclave…</div>";
  try {
    const hits = await session.search(q, 5);
    if (!hits.length) {
      box.innerHTML = "<div class='muted'>No matches.</div>";
      return;
    }
    box.innerHTML =
      "<div class='muted'>Ranked matches (search ran inside the enclave):</div>" +
      hits
        .map(
          (h) =>
            `<div class="hit"><span class="score">${h.score.toFixed(3)}</span>` +
            `<span class="role">${h.role}</span>${escapeHtml(h.text)}</div>`,
        )
        .join("");
  } catch (e) {
    box.innerHTML = `<div class='muted'>Search failed: ${escapeHtml(String(e))}</div>`;
  }
}

function escapeHtml(s) {
  const d = document.createElement("div");
  d.textContent = s;
  return d.innerHTML;
}

window.addEventListener("DOMContentLoaded", () => {
  el("connect").addEventListener("click", connect);
  el("send").addEventListener("click", send);
  el("searchbtn").addEventListener("click", search);
  el("input").addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); send(); }
  });
  el("query").addEventListener("keydown", (e) => {
    if (e.key === "Enter") { e.preventDefault(); search(); }
  });
});
