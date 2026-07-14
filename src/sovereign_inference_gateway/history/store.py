"""Sealed-blob storage over a shared, operator-visible backend.

The backend is the shared, cross-VM store: it may be a database, an object
store, or a filesystem that every confidential VM in the fleet can reach. It
holds only :class:`~crypto.SealedBlob` ciphertext, so the operator who runs and
backs up the store learns nothing but sizes and access patterns.

Any enclave that holds the user's DEK (delivered over the attested channel) can
serve that user from this shared store — that is what makes history follow the
user across VMs while staying operator-blind. Two :class:`HistoryStore`
instances over one backend model two enclaves sharing state; only the one with
the DEK can read.

Two backends ship for the reference: :class:`InMemoryBackend` (tests, single
process) and :class:`FilesystemBackend` (a directory of ciphertext files,
enough to demonstrate the cross-VM shape). A production backend implements the
same :class:`HistoryBackend` protocol against real shared storage.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Protocol

from sovereign_inference_gateway.history.crypto import (
    SealedBlob,
    open_blob,
    record_aad,
    seal,
)

RECORD = "record"
EMBEDDING = "embedding"


class HistoryBackend(Protocol):
    """Opaque ciphertext storage. Never sees a DEK or plaintext."""

    def put(self, user_id: str, record_id: str, kind: str, blob: dict[str, str]) -> None: ...

    def get(self, user_id: str, record_id: str, kind: str) -> dict[str, str] | None: ...

    def list_record_ids(self, user_id: str) -> list[str]: ...


class InMemoryBackend:
    """Process-local backend. Keyed by ``(user_id, record_id, kind)``."""

    def __init__(self) -> None:
        self._data: dict[tuple[str, str, str], dict[str, str]] = {}

    def put(self, user_id: str, record_id: str, kind: str, blob: dict[str, str]) -> None:
        self._data[(user_id, record_id, kind)] = blob

    def get(self, user_id: str, record_id: str, kind: str) -> dict[str, str] | None:
        return self._data.get((user_id, record_id, kind))

    def list_record_ids(self, user_id: str) -> list[str]:
        ids = {rid for (uid, rid, kind) in self._data if uid == user_id and kind == RECORD}
        return sorted(ids)


class FilesystemBackend:
    """Directory-backed store: ``<root>/<user_id>/<record_id>.<kind>.json``.

    Each file is a sealed blob (base64 JSON). The directory is exactly what a
    cloud operator would see — ciphertext and structure, no content.
    """

    def __init__(self, root: str | Path) -> None:
        self._root = Path(root)
        self._root.mkdir(parents=True, exist_ok=True)

    def _path(self, user_id: str, record_id: str, kind: str) -> Path:
        # user_id / record_id are opaque ids assigned by the enclave; keep them
        # filesystem-safe by construction (callers use uuids), and never allow
        # traversal.
        for part in (user_id, record_id):
            if "/" in part or ".." in part or "\x00" in part:
                raise ValueError(f"unsafe id: {part!r}")
        d = self._root / user_id
        d.mkdir(parents=True, exist_ok=True)
        return d / f"{record_id}.{kind}.json"

    def put(self, user_id: str, record_id: str, kind: str, blob: dict[str, str]) -> None:
        self._path(user_id, record_id, kind).write_text(json.dumps(blob))

    def get(self, user_id: str, record_id: str, kind: str) -> dict[str, str] | None:
        p = self._path(user_id, record_id, kind)
        if not p.exists():
            return None
        return json.loads(p.read_text())

    def list_record_ids(self, user_id: str) -> list[str]:
        d = self._root / user_id
        if not d.exists():
            return []
        ids = {p.name[: -len(f".{RECORD}.json")] for p in d.glob(f"*.{RECORD}.json")}
        return sorted(ids)


class HistoryStore:
    """Seal/open conversation turns and their embeddings for one user.

    The DEK is supplied per :class:`HistoryStore` instance (it comes from the
    session that unwrapped it inside the enclave). The store seals on write and
    opens on read; the backend only ever handles ciphertext.
    """

    def __init__(self, backend: HistoryBackend, user_id: str, dek: bytes) -> None:
        self._backend = backend
        self._user_id = user_id
        self._dek = dek

    def append_turn(
        self, record_id: str, role: str, text: str, embedding: list[float] | None = None
    ) -> None:
        """Seal and store one turn (and, if given, its embedding vector)."""
        record = {"role": role, "text": text, "ts": time.time()}
        blob = seal(
            self._dek,
            json.dumps(record).encode(),
            record_aad(self._user_id, record_id, RECORD),
        )
        self._backend.put(self._user_id, record_id, RECORD, blob.to_dict())
        if embedding is not None:
            eblob = seal(
                self._dek,
                json.dumps(embedding).encode(),
                record_aad(self._user_id, record_id, EMBEDDING),
            )
            self._backend.put(self._user_id, record_id, EMBEDDING, eblob.to_dict())

    def get_turn(self, record_id: str) -> dict | None:
        raw = self._backend.get(self._user_id, record_id, RECORD)
        if raw is None:
            return None
        plaintext = open_blob(
            self._dek,
            SealedBlob.from_dict(raw),
            expected_aad=record_aad(self._user_id, record_id, RECORD),
        )
        record = json.loads(plaintext)
        record["record_id"] = record_id
        return record

    def list_turns(self) -> list[dict]:
        turns = [self.get_turn(rid) for rid in self._backend.list_record_ids(self._user_id)]
        present = [t for t in turns if t is not None]
        present.sort(key=lambda t: t["ts"])
        return present

    def get_embedding(self, record_id: str) -> list[float] | None:
        raw = self._backend.get(self._user_id, record_id, EMBEDDING)
        if raw is None:
            return None
        plaintext = open_blob(
            self._dek,
            SealedBlob.from_dict(raw),
            expected_aad=record_aad(self._user_id, record_id, EMBEDDING),
        )
        return json.loads(plaintext)

    def all_embeddings(self) -> list[tuple[str, list[float]]]:
        """Every ``(record_id, vector)`` this user has, decrypted in-enclave."""
        out: list[tuple[str, list[float]]] = []
        for rid in self._backend.list_record_ids(self._user_id):
            vec = self.get_embedding(rid)
            if vec is not None:
                out.append((rid, vec))
        return out


def make_backend(kind: str, path: str) -> HistoryBackend:
    """Construct a backend from settings (``memory`` or ``filesystem``)."""
    if kind == "memory":
        return InMemoryBackend()
    if kind == "filesystem":
        return FilesystemBackend(path)
    raise ValueError(f"unknown history backend '{kind}' (use 'memory' or 'filesystem')")
