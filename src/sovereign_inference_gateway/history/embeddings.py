"""Embedding text — inside the enclave.

Embeddings are computed from *decrypted* text, so this only ever runs inside the
enclave, on data that is briefly plaintext in encrypted memory. The resulting
vectors are then sealed (see :mod:`store`) exactly like the messages — vectors
never rest in plaintext, because a vector leaks a great deal about its source
text.

Two embedders ship:

* :class:`ReferenceEmbedder` — a deterministic, dependency-light hashing
  embedder (no network, no model download). It is good enough to demonstrate
  and test semantic search end to end, and makes the reference runnable
  anywhere. It is *not* a quality embedding model.
* :class:`OpenAICompatibleEmbedder` — calls an OpenAI-compatible
  ``/v1/embeddings`` endpoint (the production path: a real embedding model
  served on the confidential tier).
"""

from __future__ import annotations

import hashlib
import math
import re
from typing import Protocol

import httpx

from sovereign_inference_gateway.config import Settings

_TOKEN_RE = re.compile(r"[a-z0-9]+")


class Embedder(Protocol):
    def embed(self, texts: list[str]) -> list[list[float]]:
        """Return one vector per input text."""
        ...

    @property
    def dim(self) -> int: ...


class ReferenceEmbedder:
    """Deterministic hashing bag-of-words embedder (L2-normalized).

    Each lowercase token is hashed into one of ``dim`` buckets with a signed
    weight; the vector is L2-normalized so cosine similarity is a dot product.
    Deterministic in the input text, so tests are stable and two enclaves
    embed identically. Semantics are shallow (lexical overlap), which is all the
    reference needs to show the pipeline.
    """

    def __init__(self, dim: int = 256) -> None:
        self._dim = dim

    @property
    def dim(self) -> int:
        return self._dim

    def _embed_one(self, text: str) -> list[float]:
        vec = [0.0] * self._dim
        for tok in _TOKEN_RE.findall(text.lower()):
            h = hashlib.sha256(tok.encode()).digest()
            bucket = int.from_bytes(h[:4], "big") % self._dim
            sign = 1.0 if h[4] & 1 else -1.0
            vec[bucket] += sign
        norm = math.sqrt(sum(v * v for v in vec))
        if norm == 0.0:
            return vec
        return [v / norm for v in vec]

    def embed(self, texts: list[str]) -> list[list[float]]:
        return [self._embed_one(t) for t in texts]


class OpenAICompatibleEmbedder:
    """Calls an OpenAI-compatible ``/v1/embeddings`` endpoint.

    Uses the same base URL / key settings as the completion provider. In the
    sovereign architecture this endpoint is the confidential embedding model,
    reached over the attested internal channel (``docs/design-attested-links``).
    """

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._model = settings.embedding_model_id
        self._dim = settings.embedding_dim

    @property
    def dim(self) -> int:
        return self._dim

    def embed(self, texts: list[str]) -> list[list[float]]:
        base_url = self._settings.model_base_url
        if not base_url:
            raise RuntimeError("SOVEREIGN_MODEL_BASE_URL is not set for embeddings")
        headers = {"Content-Type": "application/json"}
        if self._settings.model_api_key is not None:
            headers["Authorization"] = f"Bearer {self._settings.model_api_key.get_secret_value()}"
        resp = httpx.post(
            base_url.rstrip("/") + "/v1/embeddings",
            json={"model": self._model, "input": texts},
            headers=headers,
            timeout=self._settings.request_timeout_s,
        )
        resp.raise_for_status()
        data = resp.json().get("data") or []
        if len(data) != len(texts):
            raise RuntimeError("embeddings endpoint returned the wrong number of vectors")
        return [item["embedding"] for item in data]


def embedder_for(settings: Settings) -> Embedder:
    """Construct the embedder named in settings."""
    if settings.embedder == "reference":
        return ReferenceEmbedder(dim=settings.embedding_dim)
    if settings.embedder == "openai_compatible":
        return OpenAICompatibleEmbedder(settings)
    raise ValueError(f"unknown embedder '{settings.embedder}'")
