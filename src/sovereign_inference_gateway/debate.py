"""Multi-model debate engine (generic, parameterized).

Structure (same as production ColdVault platform REQ-058):

* Round 1 — every panel model answers independently.
* Rounds 2..(1+R) — each model sees every model's previous-round response
  (its own + anonymized peers) and produces a revised position. Only the
  immediately-previous round is ever sent (bounded context).
* Final step — a moderator synthesizes the last round, or ``moderator="none"``
  ends with the last round itself (no synthesized answer).

``debate_style`` is a named preset (``analysis`` | ``brainstorm``) of default
instruction bodies + default revision rounds. Callers may override instruction
bodies via ``round_instructions`` / ``moderator_instruction`` without changing
the structural frames (which must truthfully describe what the moderator reads).
"""

from __future__ import annotations

import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from sovereign_inference_gateway.config import Settings
from sovereign_inference_gateway.observability import METRICS
from sovereign_inference_gateway.providers import provider_for
from sovereign_inference_gateway.registry import resolve

# ---------------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------------

DEBATE_DEFAULTS: dict[str, Any] = {
    "revision_rounds_max": 10,
}

# ---------------------------------------------------------------------------
# Editable instruction bodies (style presets)
# ---------------------------------------------------------------------------

ANALYSIS_REVISION_INSTRUCTION = """1. For each point in your previous response, decide: KEEP, REVISE, or RETRACT.
   - KEEP: still stands — briefly say why the other views didn't change your mind.
   - REVISE: another expert raised something that changes your point — restate it, and say what changed.
   - RETRACT: another expert's reasoning invalidates your point — say so, and why.
2. If comparing your view to the others surfaces a genuinely NEW point you did not have before, add it — mark it clearly as NEW.
3. Do not simply restate your previous response with a preamble bolted on. Actually reconsider each point against what you just read.

Be direct and specific. This is your FINAL position — it gets synthesized into one answer next, so make it count."""

ANALYSIS_MODERATOR_INSTRUCTION = """Your job is NOT to summarize. Your job is to produce ONE single, coherent, decisive answer.

For each distinct point across all respondents' final positions:

1. IDENTIFY overlapping or conflicting points. Group them.
2. Where a point converged (multiple experts kept it, or one retracted it after seeing why) — that convergence is a strong signal. Reflect it directly; don't re-litigate it from scratch.
3. Where real disagreement survives — a point one expert still holds and another still disputes, after each already saw the other's reasoning — use your own judgment. Judge by argument QUALITY, not vote count.
4. Render a VERDICT per point: **Confirmed** / **Rejected** / **Needs Human Review** — reserve "Needs Human Review" for points where reasonable experts, having already seen each other's reasoning, still substantively disagree.
5. Do NOT narrate the back-and-forth (which expert said what, who convinced whom). State your own conclusion for each point plainly.

6. End with a clear, actionable SYNTHESIS — what should the person do?"""

ANALYSIS_SINGLE_MODERATOR_INSTRUCTION = """For each distinct point in the response:

1. Assess the point on its own merits — evidence, reasoning, specificity.
2. Render a VERDICT: **Confirmed** / **Rejected** / **Needs Human Review**.
3. State your own conclusion for each point plainly.
4. End with a clear, actionable SYNTHESIS — what should the person do?"""

ANALYSIS_INSTRUCTIONS = """

When responding, structure your analysis as a debate with yourself:

For each significant point, recommendation, or finding:

1. **POSITION**: State your point clearly (what, where, why)
2. **ARGUE FOR** (strongest case this is correct/important)
3. **ARGUE AGAINST** (strongest case this is wrong/unimportant)
4. **CONFIDENCE** (1-5) after honestly considering both sides

Be thorough and substantive. Multiple independent experts are answering the same question — your unique perspective matters."""

BRAINSTORM_REVISION_INSTRUCTION = """1. Read the other experts' ideas with genuine curiosity — look for sparks, not flaws.
2. KEEP the ideas of yours that still feel strong, and say briefly why.
3. BUILD: combine, extend, or remix — yours with theirs — where a stronger idea emerges. Mark built ideas clearly as BUILD.
4. ADD any genuinely NEW idea the exposure surfaced — mark it clearly as NEW.
5. Do NOT converge toward the group's average. Diversity is still the point.

Produce your revised set of ideas. Be direct and specific."""

BRAINSTORM_SINGLE_MODERATOR_INSTRUCTION = """Your job is to SYNTHESIZE this expert's exploration, not to judge it. There are no verdicts here — ideas are not confirmed or rejected.

1. Group the expert's related ideas; keep distinct directions visible.
2. Feature the UNIQUE or CREATIVE ideas prominently.
3. Note which ideas are strongest as developed, and which are early sketches worth expanding.
4. End with YOUR synthesis: the most promising directions, and what the person should explore next."""

BRAINSTORM_MODERATOR_INSTRUCTION = """Your job is to SYNTHESIZE, not JUDGE. There are no verdicts here — ideas are not confirmed or rejected.

1. PRESERVE DIVERSITY — do NOT flatten into consensus. Disagreement is signal, not noise.
2. Group related ideas, but keep distinct perspectives visible.
3. Feature UNIQUE or CREATIVE ideas prominently.
4. Where experts DISAGREE, highlight the disagreement and explain why each side has merit.
5. Note which ideas multiple experts converged on.
6. End with YOUR synthesis: what are the most promising directions?"""

BRAINSTORM_INSTRUCTIONS = """

When responding, explore the problem space with genuine intellectual curiosity.
Consider multiple angles (ideas, exploration, challenges, building).
Be direct and specific. Disagree with conventional wisdom when you have reason to.
Do NOT converge toward safe, expected answers. The value is in diversity of thought."""

DEBATE_STYLES: dict[str, dict[str, Any]] = {
    "analysis": {
        "round1_instruction": ANALYSIS_INSTRUCTIONS,
        "revision_instruction": ANALYSIS_REVISION_INSTRUCTION,
        "moderator_instruction": ANALYSIS_MODERATOR_INSTRUCTION,
        "single_moderator_instruction": ANALYSIS_SINGLE_MODERATOR_INSTRUCTION,
        "moderator_role": "You are a debate moderator.",
        "default_revision_rounds": 1,
    },
    "brainstorm": {
        "round1_instruction": BRAINSTORM_INSTRUCTIONS,
        "revision_instruction": BRAINSTORM_REVISION_INSTRUCTION,
        "moderator_instruction": BRAINSTORM_MODERATOR_INSTRUCTION,
        "single_moderator_instruction": BRAINSTORM_SINGLE_MODERATOR_INSTRUCTION,
        "moderator_role": "You are a brainstorm moderator.",
        "default_revision_rounds": 0,
    },
}

# ---------------------------------------------------------------------------
# Structural templates (not caller-editable)
# ---------------------------------------------------------------------------

REVISION_ROUND_TEMPLATE = """ROUND {round_no} — RECONSIDER YOUR POSITION

You already gave a response (round {prev_round_no}, below). Other independent experts answered the same question — you did not see their latest responses until now. Their anonymized round {prev_round_no} responses are below.

Read them. Then produce your REVISED response:

{instruction}

YOUR ROUND {prev_round_no} RESPONSE:
{own_response}

OTHER EXPERTS' ROUND {prev_round_no} RESPONSES (anonymized):
{peer_responses}

Original question:
{query}"""

MODERATOR_FRAME_REVISED = """{moderator_role} Multiple independent experts answered the same question independently (round 1), then reconsidered their positions across {revision_rounds_completed} revision round(s) — in each revision round, every expert saw every other expert's previous response, anonymized, and produced a revised position.

What you are reading below is each expert's FINAL (already cross-informed) position, not an untested first draft.

{instruction}

Below are the experts' final responses, followed by the original question.

{responses}

Original question:
{query}"""

MODERATOR_FRAME_INDEPENDENT = """{moderator_role} Multiple independent experts answered the same question. None of them saw the others' responses — each response below is an independent, first-pass position; no cross-exposure or revision round ran.

{instruction}

Below are the expert responses, followed by the original question.

{responses}

Original question:
{query}"""

MODERATOR_FRAME_SINGLE = """{moderator_role} Only one expert responded to this question — there was no second expert to cross-check its position against, so no cross-expose/revise round ran.

Your job is to assess that expert's response and render your own judgment on each point.

{instruction}

Below is the expert's response, followed by the original question.

{responses}

Original question:
{query}"""

_PLACEHOLDER_RE = re.compile(r"\{([A-Za-z0-9_]+)\}")


def _fill(template: str, **values: Any) -> str:
    """Substitute placeholders without rescanning replacements (no nested corruption)."""
    return _PLACEHOLDER_RE.sub(lambda m: str(values[m.group(1)]), template)


def validate_debate_params(
    debate_style: str,
    revision_rounds: int | None,
    round_instructions: dict[str, str] | None,
    moderator: str | None,
    moderator_instruction: str | None,
) -> tuple[str | None, dict[int, str] | None]:
    """Validate debate inputs. Returns ``(error_message, parsed_round_instructions)``."""
    if debate_style not in DEBATE_STYLES:
        return (
            f"Unknown debate_style: {debate_style}. Use: {', '.join(sorted(DEBATE_STYLES))}",
            None,
        )
    rr_max = DEBATE_DEFAULTS["revision_rounds_max"]
    if revision_rounds is not None and not (0 <= revision_rounds <= rr_max):
        return (f"revision_rounds must be between 0 and {rr_max}, got {revision_rounds}"), None
    effective_rr = (
        revision_rounds
        if revision_rounds is not None
        else DEBATE_STYLES[debate_style]["default_revision_rounds"]
    )
    parsed: dict[int, str] | None = None
    if round_instructions is not None:
        parsed = {}
        last_round = 1 + int(effective_rr)
        for key, text in round_instructions.items():
            try:
                k = int(key)
            except (TypeError, ValueError):
                return (f"round_instructions keys must be integer round numbers, got '{key}'"), None
            if not (1 <= k <= last_round):
                return (
                    f"round_instructions key {k} matches no requested round "
                    f"(rounds are 1..{last_round})",
                    None,
                )
            if not str(text).strip():
                return (f"round_instructions[{k}] must be a non-empty instruction string"), None
            parsed[k] = text
    if moderator_instruction is not None and not moderator_instruction.strip():
        return "moderator_instruction must be a non-empty instruction string", None
    if (
        moderator is not None
        and moderator.strip().lower() == "none"
        and moderator_instruction is not None
    ):
        return (
            'moderator_instruction can never apply when moderator is "none" — remove one of the two',
            None,
        )
    return None, parsed


def _resolve_revision_instruction(
    round_instructions: dict[int, str] | None,
    round_no: int,
    style_config: dict[str, Any],
) -> str:
    """Forward-fill revision instructions; round 1 never fills into revision rounds."""
    if round_instructions:
        for k in range(round_no, 1, -1):
            if k in round_instructions:
                return round_instructions[k]
    return style_config["revision_instruction"]


def _stale_marker(entry: dict[str, Any], expected_round: int) -> str:
    if entry["source_round"] < expected_round:
        return (
            f" [round {entry['source_round']} response — "
            f"round {expected_round} unavailable]"
        )
    return ""


def _call(
    canonical: str,
    system_prompt: str,
    user_prompt: str,
    max_tokens: int,
    settings: Settings,
) -> dict[str, Any]:
    """Never raises — failures return ``status=error`` dicts for carry-forward."""
    start = time.time()
    try:
        entry = resolve(canonical)
        text = provider_for(entry, settings).complete(
            entry, system_prompt, user_prompt, max_tokens
        )
        elapsed = round(time.time() - start, 2)
        METRICS.record(entry.canonical, True, elapsed)
        return {
            "model": entry.canonical,
            "response": text,
            "time": elapsed,
            "status": "completed",
        }
    except Exception as exc:
        elapsed = round(time.time() - start, 2)
        try:
            METRICS.record(canonical, False, elapsed)
        except Exception:
            pass
        return {
            "model": canonical,
            "response": f"[error: {exc}]",
            "time": elapsed,
            "status": "error",
        }


def run_debate(
    system_prompt: str,
    query: str,
    panel: list[str],
    moderator: str | None,
    settings: Settings,
    revision_rounds: int | None = None,
    max_tokens: int = 4096,
    debate_style: str = "analysis",
    return_individual: bool = False,
    round_instructions: dict[int, str] | None = None,
    moderator_instruction: str | None = None,
) -> dict[str, Any]:
    """Run a parameterized debate. Raises ``RuntimeError`` only for empty panel.

    On moderator failure returns ``{"error": ...}`` rather than leaking
    panelist text as a false synthesis. On all-panel-fail returns an error
    dict (callers may raise).
    """
    if not panel:
        raise RuntimeError("panel must contain at least one model")
    # Reject duplicate panel seats — index-keyed slots would otherwise collide
    # silently if keyed only by model name.
    if len(panel) != len(set(panel)):
        raise RuntimeError("panel must not contain duplicate model names")

    style_config = DEBATE_STYLES.get(debate_style)
    if not style_config:
        return {
            "error": f"Unknown debate_style: {debate_style}. "
            f"Use: {', '.join(sorted(DEBATE_STYLES))}"
        }

    start = time.time()
    requested_revision_rounds = (
        style_config["default_revision_rounds"]
        if revision_rounds is None
        else revision_rounds
    )

    caller_prompt = system_prompt if system_prompt else "You are a helpful expert assistant."
    round1_override = (round_instructions or {}).get(1)
    if round1_override is not None:
        round1_prompt = caller_prompt + "\n\n" + round1_override
    else:
        round1_prompt = caller_prompt + style_config["round1_instruction"]

    effective_config: dict[str, Any] = {
        "round_1": {
            "source": "caller" if round1_override is not None else "preset",
            "instruction": (
                round1_override
                if round1_override is not None
                else style_config["round1_instruction"]
            ).strip(),
        },
    }

    # --- Round 1 ---
    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=len(panel)) as ex:
        futures = {
            ex.submit(_call, mid, round1_prompt, query, max_tokens, settings): mid
            for mid in panel
        }
        for fut in as_completed(futures):
            results.append(fut.result())

    completed = [r for r in results if r["status"] == "completed"]
    if not completed:
        return {
            "error": "All reviewers failed",
            "reviewers_used": [],
            "individual_responses": results,
            "elapsed_s": round(time.time() - start, 3),
        }

    round1_elapsed = round(time.time() - start, 1)
    current = [dict(r, source_round=1) for r in completed]
    rounds_elapsed_s = [round1_elapsed]
    effective_revision_rounds = requested_revision_rounds if len(completed) >= 2 else 0
    revision_rounds_completed = 0

    # --- Revision rounds ---
    for round_no in range(2, effective_revision_rounds + 2):
        round_start = time.time()
        instruction = _resolve_revision_instruction(round_instructions, round_no, style_config)
        effective_config[f"round_{round_no}"] = {
            "source": (
                "caller"
                if round_instructions
                and any(k in round_instructions for k in range(2, round_no + 1))
                else "preset"
            ),
            "instruction": instruction.strip(),
        }
        prompts: list[str] = []
        for i, r in enumerate(current):
            peers = [other for j, other in enumerate(current) if j != i]
            peer_block = "\n\n".join(
                f"-- Expert {j + 1}{_stale_marker(other, round_no - 1)} --\n{other['response']}"
                for j, other in enumerate(peers)
            )
            prompts.append(
                _fill(
                    REVISION_ROUND_TEMPLATE,
                    round_no=round_no,
                    prev_round_no=round_no - 1,
                    instruction=instruction,
                    own_response=r["response"],
                    peer_responses=peer_block,
                    query=query[:4000],
                )
            )

        round_system_prompt = (
            caller_prompt
            + f"\n\nYou are now reconsidering your position in round {round_no} of a "
            "multi-expert debate, in light of the other experts' latest responses."
        )

        by_index: dict[int, dict[str, Any]] = {}
        with ThreadPoolExecutor(max_workers=len(current)) as ex:
            futures = {
                ex.submit(
                    _call, r["model"], round_system_prompt, prompts[i], max_tokens, settings
                ): i
                for i, r in enumerate(current)
            }
            for fut in as_completed(futures):
                by_index[futures[fut]] = fut.result()

        next_positions: list[dict[str, Any]] = []
        for i, r in enumerate(current):
            res = by_index.get(i)
            if res is not None and res["status"] == "completed":
                next_positions.append(
                    {
                        "model": r["model"],
                        "response": res["response"],
                        "time": res["time"],
                        "source_round": round_no,
                    }
                )
            else:
                next_positions.append(r)
        current = next_positions
        revision_rounds_completed += 1
        rounds_elapsed_s.append(round(time.time() - round_start, 1))

    final_round_no = 1 + revision_rounds_completed

    def _individual_entries() -> list[dict[str, Any]]:
        return [
            {
                "index": i,
                "model": r["model"],
                "response": r["response"],
                "time": r["time"],
                "source_round": r["source_round"],
                "fallback": r["source_round"] < final_round_no,
            }
            for i, r in enumerate(current)
        ]

    telemetry: dict[str, Any] = {
        "debate_style": debate_style,
        "panel": [r["model"] for r in current],
        "reviewers_used": [r["model"] for r in completed],
        "revision_rounds": revision_rounds_completed,
        "revision_rounds_requested": requested_revision_rounds,
        "revision_rounds_completed": revision_rounds_completed,
        "rounds_elapsed_s": rounds_elapsed_s,
        "effective_config": effective_config,
        "positions": [
            {
                "model": r["model"],
                "source_round": r["source_round"],
                "response": r["response"],
            }
            for r in current
        ],
    }

    # moderator "none"
    if moderator is None or (isinstance(moderator, str) and moderator.strip().lower() == "none"):
        return {
            **telemetry,
            "moderator": None,
            "individual_responses": _individual_entries(),
            "elapsed_s": round(time.time() - start, 3),
        }

    # --- Moderator ---
    response_block = "\n\n".join(
        f"-- Expert: {r['model']} ({r['time']}s)"
        f"{_stale_marker(r, final_round_no)} --\n{r['response']}"
        for r in current
    )
    if len(completed) == 1:
        moderator_frame = MODERATOR_FRAME_SINGLE
        default_mod_instruction = style_config["single_moderator_instruction"]
    elif revision_rounds_completed >= 1:
        moderator_frame = MODERATOR_FRAME_REVISED
        default_mod_instruction = style_config["moderator_instruction"]
    else:
        moderator_frame = MODERATOR_FRAME_INDEPENDENT
        default_mod_instruction = style_config["moderator_instruction"]

    effective_mod_instruction = (
        moderator_instruction if moderator_instruction is not None else default_mod_instruction
    )
    effective_config["moderator"] = {
        "source": "caller" if moderator_instruction is not None else "preset",
        "instruction": effective_mod_instruction.strip(),
    }
    moderator_prompt = _fill(
        moderator_frame,
        moderator_role=style_config["moderator_role"],
        revision_rounds_completed=revision_rounds_completed,
        instruction=effective_mod_instruction,
        responses=response_block,
        query=query[:4000],
    )

    mod_result = _call(
        moderator, style_config["moderator_role"], moderator_prompt, max_tokens, settings
    )
    moderator_text = mod_result.get("response") or ""
    if mod_result["status"] != "completed" or not moderator_text.strip():
        return {
            "error": f"Debate moderator failed: status={mod_result['status']}",
            **telemetry,
            "moderator": moderator,
            "elapsed_s": round(time.time() - start, 3),
        }

    result: dict[str, Any] = {
        "response": moderator_text,
        **telemetry,
        "moderator": moderator,
        "elapsed_s": round(time.time() - start, 3),
    }
    if return_individual:
        result["individual_responses"] = _individual_entries()
    return result
