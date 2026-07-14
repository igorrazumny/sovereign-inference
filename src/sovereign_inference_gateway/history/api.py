"""Session-scoped history endpoints.

  GET  /v1/enclave-key          the enclave's attested X25519 public key
  POST /v1/session              establish an attested session (hand over a wrapped DEK)
  POST /v1/history              store one turn (sealed)
  GET  /v1/history              list the session's turns (opened in-enclave)
  POST /v1/history/search       semantic search over the encrypted history

Plaintext exists only inside a live session, whose DEK lives only in enclave
memory (:mod:`session`). Every endpoint that returns cleartext requires a valid
session token; without one the caller — including the operator — can reach only
ciphertext.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, Field

from sovereign_inference_gateway.history.attested_channel import EnclaveChannel, WrappedDEK
from sovereign_inference_gateway.history.crypto import SealError
from sovereign_inference_gateway.history.embeddings import Embedder
from sovereign_inference_gateway.history.search import SemanticSearch
from sovereign_inference_gateway.history.session import Session, SessionStore
from sovereign_inference_gateway.history.store import HistoryBackend, HistoryStore


class WrappedDEKModel(BaseModel):
    client_public_key: str = Field(..., description="Base64 raw X25519 client public key.")
    nonce: str = Field(..., description="Base64 AES-GCM nonce.")
    ciphertext: str = Field(..., description="Base64 wrapped-DEK ciphertext.")


class SessionRequest(BaseModel):
    user_id: str = Field(..., min_length=1, max_length=128)
    wrapped_dek: WrappedDEKModel


class HistoryTurn(BaseModel):
    record_id: str | None = Field(None, description="Client-chosen id; server assigns one if omitted.")
    role: str = Field(..., description='"user" or "assistant".')
    text: str = Field(..., min_length=1)


class SearchRequest(BaseModel):
    query: str = Field(..., min_length=1)
    k: int = Field(5, ge=1, le=50)


def build_history_router(
    *,
    enclave: EnclaveChannel,
    sessions: SessionStore,
    backend: HistoryBackend,
    embedder: Embedder,
) -> APIRouter:
    router = APIRouter()

    def _require_session(token: str | None) -> Session:
        if not token:
            raise HTTPException(status_code=401, detail="missing X-Session-Token")
        session = sessions.get(token)
        if session is None:
            raise HTTPException(status_code=401, detail="invalid or expired session")
        return session

    def _store_for(session: Session) -> HistoryStore:
        return HistoryStore(backend, session.user_id, session.dek)

    @router.get("/v1/enclave-key")
    def enclave_key() -> dict:
        """The enclave's ephemeral X25519 public key.

        Clients MUST obtain a fresh ``/v1/attestation`` for their nonce and
        confirm that ``report_data`` binds this exact public key (see
        ``channel_binding``) *before* wrapping a DEK to it. An unbound key is
        not trustworthy — the operator could substitute their own.
        """
        return {
            "public_key": enclave.public_key_b64(),
            "algorithm": "X25519",
            "binding": (
                "report_data = SHA-256(nonce || pubkey || "
                "'sovereign-inference/channel/v1') || pubkey"
            ),
            "note": (
                "fail-closed: refuse to wrap a DEK unless a fresh attestation's "
                "report_data binds this public_key to your nonce"
            ),
        }

    @router.post("/v1/session")
    def create_session(req: SessionRequest) -> dict:
        """Unwrap the client's DEK inside the enclave and open a session."""
        try:
            dek = enclave.unwrap_dek(
                WrappedDEK.from_dict(req.wrapped_dek.model_dump())
            )
        except SealError as exc:
            raise HTTPException(status_code=400, detail=f"could not unwrap DEK: {exc}") from exc
        token, expires_in = sessions.create(req.user_id, dek)
        return {"session_token": token, "expires_in": expires_in}

    @router.post("/v1/history")
    def store_turn(
        turn: HistoryTurn, x_session_token: str | None = Header(default=None)
    ) -> dict:
        session = _require_session(x_session_token)
        store = _store_for(session)
        record_id = turn.record_id or uuid.uuid4().hex
        embedding = embedder.embed([turn.text])[0]  # computed in-enclave
        store.append_turn(record_id, turn.role, turn.text, embedding=embedding)
        return {"record_id": record_id, "stored": True}

    @router.get("/v1/history")
    def list_history(x_session_token: str | None = Header(default=None)) -> dict:
        session = _require_session(x_session_token)
        turns = _store_for(session).list_turns()
        return {"turns": turns, "count": len(turns)}

    @router.post("/v1/history/search")
    def search_history(
        req: SearchRequest, x_session_token: str | None = Header(default=None)
    ) -> dict:
        session = _require_session(x_session_token)
        search = SemanticSearch(_store_for(session), embedder)
        hits = search.search(req.query, k=req.k)
        return {
            "query": req.query,
            "hits": [
                {"record_id": h.record_id, "score": h.score, "role": h.role, "text": h.text}
                for h in hits
            ],
        }

    return router
