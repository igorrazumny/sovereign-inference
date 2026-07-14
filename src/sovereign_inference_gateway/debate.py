"""Multi-model debate engine.

A panel of models answers a question independently (round 1), then revises
across R revision rounds — in each one, every panelist sees every other
panelist's previous-round answer, anonymized, and produces a fresh position.
Only the immediately-previous round is ever fed back, so context per call stays
bounded regardless of how many rounds run. Finally a moderator synthesizes the
last round into one answer.

The point of the panel is error reduction: several models cross-checking each
other rescue mistakes a single model makes. It matters here because sovereignty
pushes you toward open-weight models you can run under your own confidential
boundary, and a debating panel of them is competitive with a single frontier
model on the tasks measured at https://benchmark.coldvault.ai.
"""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass

from sovereign_inference_gateway.config import Settings
from sovereign_inference_gateway.observability import METRICS
from sovereign_inference_gateway.providers import provider_for
from sovereign_inference_gateway.registry import ModelEntry, resolve

REVISION_ROUND_TEMPLATE = """You already answered the question below (your round {prev} response follows). \
Other independent experts answered the same question; their anonymized round {prev} responses follow. \
Read them, then produce your REVISED response.

For each point in your previous answer decide KEEP, REVISE, or RETRACT, and say why. \
If comparing your view to the others surfaces a genuinely new point, add it, marked NEW. \
Do not merely restate your previous answer. This is your final position; it gets synthesized next.

YOUR ROUND {prev} RESPONSE:
{own}

OTHER EXPERTS' ROUND {prev} RESPONSES (anonymized):
{peers}

Original question:
{query}"""

MODERATOR_TEMPLATE = """Several independent experts answered the same question, then reconsidered \
their positions across {rounds} revision round(s); each already saw the others' reasoning. \
Below are their final positions. Produce ONE coherent, decisive answer.

For each distinct point: where the experts converged, reflect it directly; where real disagreement \
survives, judge by argument quality, not vote count, and state your own conclusion. Do not narrate \
who said what. End with a clear, actionable synthesis.

Final positions:
{responses}

Original question:
{query}"""


@dataclass
class Position:
    canonical: str
    text: str
    source_round: int
    elapsed_s: float


def _call(
    entry: ModelEntry, system_prompt: str, user_prompt: str, max_tokens: int, settings: Settings
) -> tuple[bool, str, float]:
    start = time.time()
    try:
        text = provider_for(entry, settings).complete(entry, system_prompt, user_prompt, max_tokens)
        elapsed = round(time.time() - start, 2)
        METRICS.record(entry.canonical, True, elapsed)
        return True, text, elapsed
    except Exception as exc:  # a failed call never aborts the round
        elapsed = round(time.time() - start, 2)
        METRICS.record(entry.canonical, False, elapsed)
        return False, f"[error: {exc}]", elapsed


def run_debate(
    system_prompt: str,
    query: str,
    panel: list[str],
    moderator: str,
    settings: Settings,
    revision_rounds: int = 1,
    max_tokens: int = 4096,
) -> dict:
    """Run a debate and return the moderated answer plus per-panelist positions.

    A panelist whose call fails in a revision round keeps its most recent
    successful position (labeled with the round it came from) and is retried
    next round — a viewpoint is never silently dropped. Raises ``RuntimeError``
    if the whole panel fails round 1 or the moderator cannot synthesize, so a
    caller never receives a hollow "answer".
    """
    entries = [resolve(c) for c in panel]

    # --- Round 1: independent answers, in parallel ---
    round1: dict[int, Position] = {}
    with ThreadPoolExecutor(max_workers=len(entries)) as ex:
        futures = {
            ex.submit(_call, e, system_prompt, query, max_tokens, settings): i
            for i, e in enumerate(entries)
        }
        for fut in as_completed(futures):
            i = futures[fut]
            ok, text, elapsed = fut.result()
            if ok:
                round1[i] = Position(entries[i].canonical, text, 1, elapsed)

    if not round1:
        raise RuntimeError("all panelists failed in round 1")

    current: dict[int, Position] = dict(round1)
    rounds_done = 0

    # --- Revision rounds: cross-expose, anonymized, then revise ---
    for r in range(2, revision_rounds + 2):
        if len(current) < 2:
            break  # nothing to cross-expose against
        prompts: dict[int, str] = {}
        for i, pos in current.items():
            peers = [p for j, p in current.items() if j != i]
            peer_block = "\n\n".join(
                f"-- Expert {n + 1} --\n{p.text}" for n, p in enumerate(peers)
            )
            prompts[i] = REVISION_ROUND_TEMPLATE.format(
                prev=r - 1, own=pos.text, peers=peer_block, query=query
            )

        revised: dict[int, Position] = {}
        with ThreadPoolExecutor(max_workers=len(current)) as ex:
            futures = {
                ex.submit(_call, entries[i], system_prompt, prompts[i], max_tokens, settings): i
                for i in current
            }
            for fut in as_completed(futures):
                i = futures[fut]
                ok, text, elapsed = fut.result()
                if ok:
                    revised[i] = Position(entries[i].canonical, text, r, elapsed)
                else:
                    revised[i] = current[i]  # carry forward the last good position
        current = revised
        rounds_done += 1

    # --- Moderator synthesis ---
    response_block = "\n\n".join(
        f"-- Expert ({p.canonical}) --\n{p.text}" for p in current.values()
    )
    mod_entry = resolve(moderator)
    ok, text, _ = _call(
        mod_entry,
        "You are a debate moderator.",
        MODERATOR_TEMPLATE.format(rounds=rounds_done, responses=response_block, query=query),
        max_tokens,
        settings,
    )
    if not ok:
        raise RuntimeError("moderator failed to synthesize")

    return {
        "response": text,
        "moderator": mod_entry.canonical,
        "panel": [entries[i].canonical for i in sorted(current)],
        "revision_rounds": rounds_done,
        "positions": [
            {"model": p.canonical, "source_round": p.source_round, "response": p.text}
            for p in current.values()
        ],
    }
