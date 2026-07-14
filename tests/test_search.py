"""Embeddings + in-enclave semantic search."""

from __future__ import annotations

import math
import os

from sovereign_inference_gateway.history.crypto import DEK_BYTES
from sovereign_inference_gateway.history.embeddings import ReferenceEmbedder
from sovereign_inference_gateway.history.search import SemanticSearch, cosine_top_k
from sovereign_inference_gateway.history.store import HistoryStore, InMemoryBackend


def test_reference_embedder_deterministic_and_normalized() -> None:
    emb = ReferenceEmbedder(dim=128)
    a = emb.embed(["the quick brown fox"])[0]
    b = emb.embed(["the quick brown fox"])[0]
    assert a == b
    assert len(a) == 128
    assert math.isclose(math.sqrt(sum(x * x for x in a)), 1.0, rel_tol=1e-9)


def test_reference_embedder_similar_texts_score_higher() -> None:
    emb = ReferenceEmbedder(dim=256)
    v_ml = emb.embed(["machine learning models and neural networks"])[0]
    v_ml2 = emb.embed(["neural networks are machine learning models"])[0]
    v_food = emb.embed(["a recipe for tomato soup with basil"])[0]
    sim_related = sum(x * y for x, y in zip(v_ml, v_ml2, strict=True))
    sim_unrelated = sum(x * y for x, y in zip(v_ml, v_food, strict=True))
    assert sim_related > sim_unrelated


def test_cosine_top_k_ranks() -> None:
    q = [1.0, 0.0]
    cands = [("a", [1.0, 0.0]), ("b", [0.0, 1.0]), ("c", [0.9, 0.1])]
    ranked = cosine_top_k(q, cands, k=2)
    assert [rid for rid, _ in ranked] == ["a", "c"]
    assert ranked[0][1] > ranked[1][1]


def test_cosine_top_k_edge_cases() -> None:
    assert cosine_top_k([1.0], [], 3) == []
    assert cosine_top_k([0.0, 0.0], [("a", [1.0, 0.0])], 1) == []  # zero query
    assert cosine_top_k([1.0, 0.0], [("a", [1.0, 0.0])], 0) == []


def test_semantic_search_end_to_end() -> None:
    emb = ReferenceEmbedder(dim=256)
    store = HistoryStore(InMemoryBackend(), "alice", os.urandom(DEK_BYTES))
    corpus = {
        "r1": "confidential computing keeps memory encrypted from the host",
        "r2": "tomato soup recipe with fresh basil and cream",
        "r3": "AMD SEV-SNP encrypts virtual machine memory with per-VM keys",
        "r4": "the weather in the mountains was cold and clear",
    }
    for rid, text in corpus.items():
        store.append_turn(rid, "user", text, embedding=emb.embed([text])[0])

    hits = SemanticSearch(store, emb).search("encrypted VM memory", k=2)
    ids = [h.record_id for h in hits]
    # The two memory-encryption records should rank above soup and weather.
    assert set(ids) == {"r1", "r3"}
    assert hits[0].score >= hits[1].score
    assert all(h.text for h in hits)  # records were opened in-enclave
