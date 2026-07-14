"""Sessions — the only place a live DEK exists, and only in memory.

When a client establishes an attested channel and hands over its wrapped DEK,
the enclave unwraps it and parks it in a session here, keyed by an opaque,
unguessable token returned to the client. Subsequent history calls carry the
token; the DEK is looked up, used, and never written anywhere.

Everything about a session is deliberately ephemeral:

* it lives in process memory only (SEV-SNP-encrypted; unreadable by the host);
* it is never persisted, logged, or included in any response;
* it expires, and can be dropped, so a DEK's lifetime is bounded.

A restart or crash loses all sessions — by design. A client simply
re-establishes the channel; nothing sensitive survived to leak.
"""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass, field


@dataclass
class Session:
    user_id: str
    dek: bytes = field(repr=False)  # never show the key, even in a traceback
    created_at: float
    expires_at: float


class SessionStore:
    """In-memory session table with TTL. Not persisted."""

    def __init__(self, ttl_seconds: float = 3600.0) -> None:
        self._ttl = ttl_seconds
        self._sessions: dict[str, Session] = {}

    def create(self, user_id: str, dek: bytes) -> tuple[str, float]:
        """Create a session, returning ``(token, expires_in_seconds)``."""
        token = secrets.token_urlsafe(32)
        now = time.time()
        self._sessions[token] = Session(
            user_id=user_id, dek=dek, created_at=now, expires_at=now + self._ttl
        )
        return token, self._ttl

    def get(self, token: str) -> Session | None:
        session = self._sessions.get(token)
        if session is None:
            return None
        if session.expires_at < time.time():
            # Drop the reference so the key is no longer held.
            self._sessions.pop(token, None)
            return None
        return session

    def drop(self, token: str) -> None:
        self._sessions.pop(token, None)

    def purge_expired(self) -> int:
        now = time.time()
        expired = [t for t, s in self._sessions.items() if s.expires_at < now]
        for t in expired:
            self._sessions.pop(t, None)
        return len(expired)
