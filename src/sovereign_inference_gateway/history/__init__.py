"""Confidential conversation history.

A user's history — the messages and their embeddings — is readable only inside
the attested SEV-SNP enclave and by the user who holds the passphrase. It is
stored centrally and shared across confidential VMs, yet the cloud operator
never sees plaintext: everything at rest is a sealed blob, and the key that
opens it reaches the enclave only over an attested channel (see
``attested_channel``) and lives only in enclave memory for the session.

Layout:

- :mod:`crypto`            envelope encryption (AES-256-GCM under a per-user DEK)
- :mod:`attested_channel` X25519/HKDF wrap of the DEK to the attested enclave key
- :mod:`store`            sealed-blob storage over a pluggable shared backend
- :mod:`embeddings`       in-enclave embedding of decrypted text
- :mod:`search`           in-enclave cosine top-k over decrypted vectors
- :mod:`session`          in-memory session -> DEK binding (never persisted)
- :mod:`api`              the session-scoped history endpoints

See ``docs/encrypted-history.md`` for the full design and threat model.
"""
