from __future__ import annotations

from dataclasses import FrozenInstanceError

import pytest

from sovereign_inference_gateway.registry import (
    DEFAULT_MODERATOR,
    DEFAULT_PANEL,
    MODELS,
    resolve,
)


def test_resolve_known():
    entry = resolve("oss-large")
    assert entry.canonical == "oss-large"
    assert entry.model_id == "llama-3.3-70b-instruct"


def test_resolve_unknown_fails_loud():
    with pytest.raises(KeyError) as exc:
        resolve("gpt-does-not-exist")
    # the error lists the registered names so the caller can correct it
    assert "oss-large" in str(exc.value)


def test_no_model_id_is_latest():
    # a silently-moving "latest" tag is exactly what the registry prevents
    for entry in MODELS.values():
        assert "latest" not in entry.model_id.lower()


def test_defaults_are_registered():
    for name in [*DEFAULT_PANEL, DEFAULT_MODERATOR]:
        assert name in MODELS


def test_model_entry_is_frozen():
    entry = resolve("oss-large")
    with pytest.raises(FrozenInstanceError):
        entry.model_id = "mutated"  # type: ignore[misc]
