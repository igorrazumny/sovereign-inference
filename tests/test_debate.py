from __future__ import annotations

import pytest

from sovereign_inference_gateway import debate as debate_mod
from sovereign_inference_gateway.config import Settings
from sovereign_inference_gateway.debate import run_debate

MOCK = Settings(use_mock_provider=True)


def test_single_revision_round_synthesizes():
    out = run_debate(
        system_prompt="s",
        query="what is confidential computing?",
        panel=["oss-large", "oss-reasoning", "oss-mixture"],
        moderator="oss-frontier",
        settings=MOCK,
        revision_rounds=1,
    )
    assert out["revision_rounds"] == 1
    assert out["moderator"] == "oss-frontier"
    assert len(out["positions"]) == 3
    # every final position came from the revision round (round 2)
    assert all(p["source_round"] == 2 for p in out["positions"])
    assert out["response"].startswith("[oss-frontier]")


def test_zero_revision_rounds_is_round1_only():
    out = run_debate(
        system_prompt="s", query="q",
        panel=["oss-large", "oss-reasoning"], moderator="oss-frontier",
        settings=MOCK, revision_rounds=0,
    )
    assert out["revision_rounds"] == 0
    assert all(p["source_round"] == 1 for p in out["positions"])


def test_peers_are_anonymized_in_revision_prompt(monkeypatch):
    """The revision prompt a panelist sees must label peers 'Expert N', never
    by model name — otherwise cross-exposure leaks identity and biases revision.

    The spy returns neutral content (no model name) so the only place a model
    name could appear in the prompt is a label; the engine must not put one there.
    """
    seen_prompts: list[str] = []

    class Spy:
        def complete(self, entry, system_prompt, user_prompt, max_tokens):
            seen_prompts.append(user_prompt)
            return "a neutral prior answer"

    monkeypatch.setattr(debate_mod, "provider_for", lambda entry, settings: Spy())
    run_debate(
        system_prompt="s", query="q",
        panel=["oss-large", "oss-reasoning"], moderator="oss-frontier",
        settings=MOCK, revision_rounds=1,
    )
    revision_prompts = [p for p in seen_prompts if "OTHER EXPERTS" in p]
    assert revision_prompts, "expected at least one revision prompt"
    for p in revision_prompts:
        assert "-- Expert 1 --" in p                       # peers labeled by position
        assert "oss-reasoning" not in p and "oss-large" not in p  # never by model name


def test_failed_panelist_is_carried_forward(monkeypatch):
    """A panelist that fails in a revision round keeps its last good position
    (never silently dropped) and stays in the panel."""
    real = debate_mod._call

    def flaky(entry, system_prompt, user_prompt, max_tokens, settings):
        # fail oss-reasoning only during the revision round (after round 1)
        if entry.canonical == "oss-reasoning" and "OTHER EXPERTS" in user_prompt:
            return False, "[error: boom]", 0.0
        return real(entry, system_prompt, user_prompt, max_tokens, settings)

    monkeypatch.setattr(debate_mod, "_call", flaky)
    out = run_debate(
        system_prompt="s", query="q",
        panel=["oss-large", "oss-reasoning"], moderator="oss-frontier",
        settings=MOCK, revision_rounds=1,
    )
    by_model = {p["model"]: p for p in out["positions"]}
    assert set(by_model) == {"oss-large", "oss-reasoning"}
    # the failing panelist is retained from round 1, not dropped
    assert by_model["oss-reasoning"]["source_round"] == 1
    assert by_model["oss-large"]["source_round"] == 2


def test_all_panelists_fail_raises(monkeypatch):
    monkeypatch.setattr(
        debate_mod, "_call",
        lambda *a, **k: (False, "[error]", 0.0),
    )
    with pytest.raises(RuntimeError, match="all panelists failed"):
        run_debate(
            system_prompt="s", query="q",
            panel=["oss-large", "oss-reasoning"], moderator="oss-frontier",
            settings=MOCK, revision_rounds=1,
        )
