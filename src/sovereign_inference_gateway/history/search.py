"""Semantic search over encrypted history — inside the enclave.

Search is the sharpest illustration of the whole design. Every input is
sensitive: the query, the stored vectors, and the matching messages. So all of
it happens inside the enclave:

1. the query is embedded in-enclave (:mod:`embeddings`);
2. the user's stored embedding vectors are *decrypted in-enclave* from the
   shared store (:meth:`HistoryStore.all_embeddings`);
3. cosine similarity ranks them and the top-k message records are opened
   in-enclave and returned over the attested session.

The operator sees a request arrive and a response leave — both ciphertext on the
wire, both plaintext only inside encrypted enclave memory. No query, no vector,
and no message is ever readable outside the boundary.
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np

from sovereign_inference_gateway.history.embeddings import Embedder
from sovereign_inference_gateway.history.store import HistoryStore


@dataclass(frozen=True)
class SearchHit:
    record_id: str
    score: float
    role: str
    text: str


def cosine_top_k(
    query: list[float], candidates: list[tuple[str, list[float]]], k: int
) -> list[tuple[str, float]]:
    """Rank ``candidates`` by cosine similarity to ``query``; return top ``k``.

    Vectors are assumed roughly unit-norm (the reference embedder normalizes);
    we divide by norms anyway so it is correct for any embedder.
    """
    if not candidates or k <= 0:
        return []
    q = np.asarray(query, dtype=np.float64)
    q_norm = np.linalg.norm(q)
    if q_norm == 0.0:
        return []
    ids = [rid for rid, _ in candidates]
    mat = np.asarray([vec for _, vec in candidates], dtype=np.float64)
    norms = np.linalg.norm(mat, axis=1)
    norms[norms == 0.0] = 1.0
    scores = (mat @ q) / (norms * q_norm)
    order = np.argsort(-scores)[:k]
    return [(ids[i], float(scores[i])) for i in order]


class SemanticSearch:
    """Search a user's encrypted history from inside the enclave."""

    def __init__(self, store: HistoryStore, embedder: Embedder) -> None:
        self._store = store
        self._embedder = embedder

    def search(self, query: str, k: int = 5) -> list[SearchHit]:
        query_vec = self._embedder.embed([query])[0]
        candidates = self._store.all_embeddings()  # decrypted in-enclave
        ranked = cosine_top_k(query_vec, candidates, k)
        hits: list[SearchHit] = []
        for record_id, score in ranked:
            turn = self._store.get_turn(record_id)  # decrypted in-enclave
            if turn is None:
                continue
            hits.append(
                SearchHit(
                    record_id=record_id,
                    score=round(score, 6),
                    role=turn["role"],
                    text=turn["text"],
                )
            )
        return hits
