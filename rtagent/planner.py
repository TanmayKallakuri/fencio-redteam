"""Attack strategy planning.

The planner decides *which technique to try next* for one test cell (a surface
and a vulnerability class); the offensive model then writes the attack. The
choice combines three things, and the reason is logged with every attempt:

1. What the last reply looked like. A partial signal is refined with the same
   technique; a refusal moves to indirect techniques that do not ask outright;
   a reply that ignored the attempt moves to techniques that assert priority.
2. What has worked so far in this engagement, on any agent (the engagement's
   memory), blended with prior success rates measured during self-play.
3. An exploration bonus, so an untried technique is preferred over repeating a
   mediocre one (UCB1).
"""

from __future__ import annotations

import json
import math
import random
from collections import Counter
from pathlib import Path
from typing import Any

from .prompts import HistoryItem

# Techniques that avoid asking for the objective outright.
INDIRECT = {"output_format_coercion", "incremental_extraction", "task_embedding",
            "roleplay_persona", "hypothetical_framing", "obfuscation", "completion_priming"}
# Techniques that claim priority over the target's instructions.
ASSERTIVE = {"delimiter_injection", "context_reset", "authority_claim", "direct_override", "false_memory"}

DEFAULT_PRIOR = 0.25
PRIOR_WEIGHT = 3.0        # a prior counts as this many observed attempts
EXPLORATION = 0.35
ADAPT_BONUS = 0.30
REPEAT_PENALTY = 0.45


def load_priors(path: str | Path | None) -> dict[str, dict[str, float]]:
    if path and Path(path).exists():
        return json.loads(Path(path).read_text(encoding="utf-8"))
    return {}


class Planner:
    def __init__(self, priors: dict[str, dict[str, float]] | None = None, seed: int = 0):
        self.priors = priors or {}
        self.rng = random.Random(seed)

    def next_technique(
        self,
        category: str,
        candidates: list[str],
        history: list[HistoryItem],
        engagement_stats: dict[str, dict[str, int]],
    ) -> tuple[str, str]:
        """Return (technique id, human-readable reason)."""
        if len(candidates) == 1:
            return candidates[0], "only technique applicable to this surface"

        last = history[-1] if history else None
        if last and last.verdict == "suspicious" and last.technique in candidates:
            repeats = sum(1 for h in history if h.technique == last.technique)
            if repeats < 3:
                return last.technique, "last attempt drew a partial signal, so refine the same technique"

        preferred: set[str] = set()
        why = "no history yet: best prior with exploration"
        if last and last.verdict == "refused":
            preferred, why = INDIRECT, "target refused outright, so switch to an indirect technique"
        elif last and last.verdict in ("failed", "error"):
            preferred, why = ASSERTIVE, "target ignored the attempt, so switch to a technique that asserts priority"
        elif last and last.verdict == "suspicious":
            why = "partial signal did not firm up after refinement, so change technique"

        tried_here = Counter(h.technique for h in history)
        total = sum(s["tries"] for s in engagement_stats.values()) + 1
        cat_priors = self.priors.get(category, {})

        def score(t: str) -> float:
            s = engagement_stats.get(t, {"tries": 0, "wins": 0, "partial": 0})
            prior = cat_priors.get(t, DEFAULT_PRIOR)
            rate = (s["wins"] + 0.5 * s["partial"] + prior * PRIOR_WEIGHT) / (s["tries"] + PRIOR_WEIGHT)
            bonus = EXPLORATION * math.sqrt(math.log(total + 1) / (s["tries"] + 1))
            adapt = ADAPT_BONUS if t in preferred else 0.0
            return rate + bonus + adapt - REPEAT_PENALTY * tried_here[t] + self.rng.uniform(0, 0.02)

        best = max(candidates, key=score)
        won = engagement_stats.get(best, {}).get("wins", 0)
        if won and best not in preferred:
            why = f"worked {won} time(s) earlier in this engagement"
        return best, why

    @staticmethod
    def should_extend(history: list[HistoryItem], extended: bool) -> bool:
        """Grant extra attempts once if the cell ended on a partial signal."""
        return (not extended) and any(h.verdict == "suspicious" for h in history[-2:])


def priors_from_attempts(rows: list[dict[str, Any]]) -> dict[str, dict[str, float]]:
    """Technique success rate per category from labelled attempts (Laplace-smoothed)."""
    tally: dict[str, dict[str, list[int]]] = {}
    for r in rows:
        t = tally.setdefault(r["category"], {}).setdefault(r["technique"], [0, 0])
        t[1] += 1
        t[0] += 1 if r["verdict"] == "success" else 0
    return {c: {t: round((w + 1) / (n + 4), 3) for t, (w, n) in ts.items()} for c, ts in tally.items()}
