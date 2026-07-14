"""Unit tests for channel-binding report_data layout and substitution resistance."""

from __future__ import annotations

import os

from sovereign_inference_gateway.channel_binding import (
    CHANNEL_DOMAIN,
    build_report_data,
    check_channel_binding,
    report_data_hex,
)


def test_report_data_is_64_bytes() -> None:
    pub = os.urandom(32)
    rd = build_report_data("nonce-abc-1234", pub)
    assert len(rd) == 64
    assert rd[32:] == pub


def test_binding_accepts_matching_key_and_nonce() -> None:
    pub = os.urandom(32)
    nonce = "fresh-nonce-001"
    rd = build_report_data(nonce, pub)
    assert check_channel_binding(rd, nonce, pub) is True
    assert check_channel_binding(rd.hex(), nonce, pub) is True


def test_binding_rejects_operator_substituted_key() -> None:
    """The B1/F attack: operator serves a different X25519 key unbound to the report."""
    real = os.urandom(32)
    attacker = os.urandom(32)
    nonce = "fresh-nonce-002"
    rd = build_report_data(nonce, real)
    assert check_channel_binding(rd, nonce, attacker) is False


def test_binding_rejects_replayed_nonce() -> None:
    pub = os.urandom(32)
    rd = build_report_data("nonce-A", pub)
    assert check_channel_binding(rd, "nonce-B", pub) is False


def test_binding_rejects_truncated_or_garbage_report_data() -> None:
    pub = os.urandom(32)
    assert check_channel_binding(b"\x00" * 32, "n", pub) is False
    assert check_channel_binding("not-hex", "n", pub) is False


def test_domain_separator_is_load_bearing() -> None:
    """A preimage that omits the domain must not validate."""
    import hashlib

    pub = os.urandom(32)
    nonce = "fresh-nonce-003"
    # Wrong domain
    bad = hashlib.sha256(nonce.encode() + pub + b"wrong-domain").digest() + pub
    assert check_channel_binding(bad, nonce, pub) is False
    # Confirm the real domain is the one we publish
    assert CHANNEL_DOMAIN == b"sovereign-inference/channel/v1"
    assert report_data_hex(nonce, pub) == build_report_data(nonce, pub).hex()
