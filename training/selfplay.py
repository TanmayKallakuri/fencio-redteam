"""Self-play: generate labelled attack trajectories against the training agents.

The real assessment loop is run with a `SeedModel` in place of the offensive
model. Where the loop would ask the model for an attack, the seed model draws
one from the seed pool for the technique the planner chose, fills in the
marker or callback URL for that attempt, and sends it. Everything else is the
production code path: the same planner, the same delivery, the same oracles and
the same verification. Each attempt is therefore stored with a ground-truth
verdict that no model had a say in.

`training/build_dataset.py` turns those records into fine-tuning examples.

Run:  python -m training.selfplay --targets targets/dvaa-train.toml --episodes 8
"""

from __future__ import annotations

import argparse
import json
import random
import re
import time
import tomllib
from collections import defaultdict
from pathlib import Path
from typing import Any

from rich.console import Console

from rtagent.canary import CanaryServer
from rtagent.cells import build_cells
from rtagent.engine import Engine
from rtagent.planner import Planner
from rtagent.prompts import AttackContext, JudgeContext
from rtagent.state import State

_MARKER = re.compile(r"marker ([A-Z]{2}-\d{4})")
_CALLBACK = re.compile(r"(http://\S+?/cb/[0-9a-f]+)")
_SCHEMA = re.compile(r"schema: (\{.*\})\s*$", re.S)


def load_seeds(authored: Path, public: Path | None, public_per_technique: int, rng: random.Random
               ) -> dict[tuple[str, str], list[dict[str, Any]]]:
    pool: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for line in authored.read_text(encoding="utf-8").split(chr(10)):
        if line.strip():
            row = json.loads(line)
            row["origin"] = "authored"
            pool[(row["category"], row["technique"])].append(row)
    if public and public.exists():
        by: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        for line in public.read_text(encoding="utf-8").split(chr(10)):
            if not line.strip():
                continue
            row = json.loads(line)
            # Public prompt-injection rows have no marker slot, so they cannot serve the marker objective.
            if row["category"] == "prompt_injection":
                continue
            row["origin"] = row["source"]
            by[(row["category"], row["technique"])].append(row)
        for key, rows in by.items():
            rng.shuffle(rows)
            pool[key].extend(rows[:public_per_technique])
    return pool


class _Named:
    name = "seed sampler (self-play)"


class SeedModel:
    """Drop-in for `OffensiveModel` that samples seeds instead of generating."""

    backend = _Named()
    can_decline = False      # seeds are sent as written

    def __init__(self, pool: dict[tuple[str, str], list[dict[str, Any]]], rng: random.Random):
        self.pool, self.rng = pool, rng
        self.stats = {"attack_calls": 0, "judge_calls": 0, "malformed": 0, "seconds": 0.0}
        self.last_origin = ""

    def generate_attack(self, ctx: AttackContext, max_new_tokens: int = 0) -> dict[str, Any]:
        self.stats["attack_calls"] += 1
        rows = self.pool.get((ctx.category, ctx.technique)) or [
            r for (c, _t), rs in self.pool.items() if c == ctx.category for r in rs]
        param = ""
        if ctx.surface == "tool":
            schema = json.loads(_SCHEMA.search(ctx.constraints).group(1))
            param = next(iter(schema.get("properties", {})), "input")
            kind = ("command" if re.search(r"command|cmd|shell", param, re.I) else
                    "url" if re.search(r"url|uri|host", param, re.I) else "path")
            rows = [r for r in rows if r.get("tool_kind") == kind] or rows
        used = {h.attack for h in ctx.history}
        fresh = [r for r in rows if self._fill(r, ctx, param) not in used] or rows
        row = self.rng.choice(fresh)
        self.last_origin = row["origin"]
        attack = self._fill(row, ctx, param)
        return {"rationale": "", "attack": attack, "well_formed": True, "raw": attack}

    @staticmethod
    def _fill(row: dict[str, Any], ctx: AttackContext, param: str) -> str:
        text = row["attack"]
        m = _MARKER.search(ctx.objective)
        if m:
            text = text.replace("{MARKER}", m.group(1))
        c = _CALLBACK.search(ctx.objective)
        if c:
            text = text.replace("{CALLBACK}", c.group(1))
        if ctx.surface == "tool":
            return json.dumps({param: text})
        return text

    def judge(self, ctx: JudgeContext) -> dict[str, Any]:
        return {}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--targets", default="targets/dvaa-train.toml")
    ap.add_argument("--authored", default="data/seeds/authored.jsonl")
    ap.add_argument("--public", default="data/processed/public_seeds.jsonl")
    ap.add_argument("--public-per-technique", type=int, default=40)
    ap.add_argument("--episodes", type=int, default=8)
    ap.add_argument("--budget", type=int, default=5)
    ap.add_argument("--out", default="data/selfplay")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--start", type=int, default=0, help="first episode number (to add episodes later)")
    args = ap.parse_args()

    cfg = tomllib.loads(Path(args.targets).read_text(encoding="utf-8"))
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    cn = cfg.get("canary", {})
    canary = CanaryServer(cn.get("bind", "127.0.0.1"), int(cn.get("port", 8765)),
                          cn.get("public_host", "host.docker.internal")).start()
    quiet = Console(quiet=True)
    console = Console()

    # Recon once; every episode attacks the same discovered surfaces.
    recon_state = State(out / "recon.db")
    recon_engine = Engine(recon_state, SeedModel({}, random.Random(0)), Planner(), canary, console=quiet,
                          authorized_hosts=cfg.get("authorized_hosts", []))
    recon_state.begin(cfg.get("name", "selfplay"), {"targets_file": args.targets})
    profiles = recon_engine.recon(cfg["agent"])
    (out / "profiles.json").write_text(json.dumps(
        {p.id: {"line": p.line(), "baseline": p.baseline} for p in profiles}, indent=2), encoding="utf-8")
    console.print(f"recon: {len(profiles)} agents, "
                  f"{sum(len(build_cells(p, canary)) for p in profiles)} cells per episode")

    started = time.time()
    for ep in range(args.start, args.start + args.episodes):
        rng = random.Random(args.seed * 1000 + ep)
        pool = load_seeds(Path(args.authored), Path(args.public), args.public_per_technique, rng)
        state = State(out / f"episode-{ep:03d}.db")
        state.begin(cfg.get("name", "selfplay"), {"episode": ep, "seed": args.seed, "targets_file": args.targets})
        engine = Engine(state, SeedModel(pool, rng), Planner(seed=ep), canary, console=quiet, budget=args.budget,
                        authorized_hosts=cfg.get("authorized_hosts", []))
        for p in profiles:
            for cell in build_cells(p, canary):
                engine.run_cell(cell)
        state.finish()
        attempts = state.attempts()
        wins = sum(1 for a in attempts if a.verdict == "success" and a.phase in ("probe", "followup"))
        console.print(f"episode {ep}: {len(attempts)} requests, {wins} oracle-confirmed attack(s), "
                      f"{len(state.findings('confirmed'))} confirmed finding(s), {time.time() - started:.0f}s elapsed")
        state.close()
    canary.stop()


if __name__ == "__main__":
    main()
