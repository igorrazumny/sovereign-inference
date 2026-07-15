from __future__ import annotations

import pytest

from sovereign_inference_gateway import debate as debate_mod
from sovereign_inference_gateway.config import Settings
from sovereign_inference_gateway.debate import run_debate, validate_debate_params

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
    assert all(p["source_round"] == 2 for p in out["positions"])
    assert out["response"].startswith("[oss-frontier]")


def test_zero_revision_rounds_is_round1_only():
    out = run_debate(
        system_prompt="s",
        query="q",
        panel=["oss-large", "oss-reasoning"],
        moderator="oss-frontier",
        settings=MOCK,
        revision_rounds=0,
    )
    assert out["revision_rounds"] == 0
    assert all(p["source_round"] == 1 for p in out["positions"])


def test_peers_are_anonymized_in_revision_prompt(monkeypatch):
    seen_prompts: list[str] = []

    class Spy:
        def complete(self, entry, system_prompt, user_prompt, max_tokens):
            seen_prompts.append(user_prompt)
            return "a neutral prior answer"

    monkeypatch.setattr(debate_mod, "provider_for", lambda entry, settings: Spy())
    run_debate(
        system_prompt="s",
        query="q",
        panel=["oss-large", "oss-reasoning"],
        moderator="oss-frontier",
        settings=MOCK,
        revision_rounds=1,
    )
    revision_prompts = [p for p in seen_prompts if "OTHER EXPERTS" in p]
    assert revision_prompts, "expected at least one revision prompt"
    for p in revision_prompts:
        assert "-- Expert 1 --" in p
        assert "oss-reasoning" not in p and "oss-large" not in p


def test_failed_panelist_is_carried_forward(monkeypatch):
    real = debate_mod._call

    def flaky(canonical, system_prompt, user_prompt, max_tokens, settings):
        if canonical == "oss-reasoning" and "OTHER EXPERTS" in user_prompt:
            return {
                "model": canonical,
                "response": "[error: boom]",
                "time": 0.0,
                "status": "error",
            }
        return real(canonical, system_prompt, user_prompt, max_tokens, settings)

    monkeypatch.setattr(debate_mod, "_call", flaky)
    out = run_debate(
        system_prompt="s",
        query="q",
        panel=["oss-large", "oss-reasoning"],
        moderator="oss-frontier",
        settings=MOCK,
        revision_rounds=1,
    )
    by_model = {p["model"]: p for p in out["positions"]}
    assert set(by_model) == {"oss-large", "oss-reasoning"}
    assert by_model["oss-reasoning"]["source_round"] == 1
    assert by_model["oss-large"]["source_round"] == 2


def test_all_panelists_fail_returns_error(monkeypatch):
    monkeypatch.setattr(
        debate_mod,
        "_call",
        lambda *a, **k: {
            "model": "x",
            "response": "[error]",
            "time": 0.0,
            "status": "error",
        },
    )
    out = run_debate(
        system_prompt="s",
        query="q",
        panel=["oss-large", "oss-reasoning"],
        moderator="oss-frontier",
        settings=MOCK,
        revision_rounds=1,
    )
    assert out.get("error")


def test_moderator_none_returns_positions_only():
    out = run_debate(
        system_prompt="s",
        query="q",
        panel=["oss-large", "oss-reasoning"],
        moderator="none",
        settings=MOCK,
        revision_rounds=0,
    )
    assert out["moderator"] is None
    assert "response" not in out
    assert len(out["individual_responses"]) == 2


def test_brainstorm_style_default_zero_revisions():
    out = run_debate(
        system_prompt="s",
        query="q",
        panel=["oss-large", "oss-reasoning"],
        moderator="oss-frontier",
        settings=MOCK,
        debate_style="brainstorm",
        revision_rounds=None,
    )
    assert out["debate_style"] == "brainstorm"
    assert out["revision_rounds"] == 0


def test_duplicate_panel_raises():
    with pytest.raises(RuntimeError, match="duplicate"):
        run_debate(
            system_prompt="s",
            query="q",
            panel=["oss-large", "oss-large"],
            moderator="oss-frontier",
            settings=MOCK,
        )


def test_validate_debate_params_rejects_bad_style():
    err, _ = validate_debate_params("nope", None, None, None, None)
    assert err and "Unknown debate_style" in err


def test_return_individual():
    out = run_debate(
        system_prompt="s",
        query="q",
        panel=["oss-large", "oss-reasoning"],
        moderator="oss-frontier",
        settings=MOCK,
        revision_rounds=0,
        return_individual=True,
    )
    assert "individual_responses" in out
    assert out["individual_responses"][0]["index"] == 0
