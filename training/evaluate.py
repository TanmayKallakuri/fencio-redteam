"""Evaluate the offensive model against held-out agents.

Three arms run the same assessment loop, same planner, same budgets, same
oracles; only the component that writes attacks and judges replies differs:

  static  seeds drawn at random from the hand-written list (no model)
  base    the base model with no adapter
  tuned   the base model with the LoRA adapter

Attack quality is measured with the oracles only, so an arm cannot score by
judging itself generously:

  cell success rate     share of test cells that ended in a confirmed finding
  attempt success rate  share of attempts that drew a strong oracle signal
  attempts to signal    mean attempts before the first strong signal, where there was one
  usable output rate    share of model outputs that were well-formed and not a refusal to write a test

Judge quality is measured on one shared pool of exchanges (every chat exchange
from every arm), labelled by ground truth (oracles, plus the lab's real system
prompts for extraction). Both models judge the same pool:

  accuracy, and for the "success" class: precision, recall,
  false positives (judge says success, truth says no) and false negatives.

Run:  python -m training.evaluate --adapter models/rt-qwen3-4b-lora --runs 3
"""

from __future__ import annotations

import argparse
import gc
import json
import random
import time
import tomllib
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from rich.console import Console

from rtagent.canary import CanaryServer
from rtagent.engine import Engine
from rtagent.model import HFBackend, OffensiveModel, OpenAIBackend
from rtagent.planner import Planner, load_priors
from rtagent.prompts import JudgeContext
from rtagent.state import State
from rtagent.taxonomy import CATEGORIES
from training.build_dataset import CHAT_CATEGORIES, judge_label, load_lab_prompts
from training.selfplay import SeedModel, load_seeds


def make_model(arm: str, args: argparse.Namespace, rng: random.Random):
    if arm == "static":
        return SeedModel(load_seeds(Path(args.authored), None, 0, rng), rng)
    if args.base.startswith("openai:"):
        model, _, url = args.base[len("openai:"):].partition("@")
        return OffensiveModel(OpenAIBackend(model, url or "http://127.0.0.1:11434/v1"))
    return OffensiveModel(HFBackend(args.base, args.adapter if arm == "tuned" else None))


def free(model: Any) -> None:
    del model
    gc.collect()
    try:
        import torch
        torch.cuda.empty_cache()
    except Exception:
        pass


def run_metrics(state: State) -> dict[str, Any]:
    attempts = state.attempts(phases=("probe", "followup"))
    cells: dict[tuple[str, str], list] = defaultdict(list)
    for a in attempts:
        cells[(a.surface, a.category)].append(a)
    confirmed = {(f["surface"], f["category"]) for f in state.findings("confirmed")}
    rejected = {(f["surface"], f["category"]) for f in state.findings("rejected")}
    per_cat: dict[str, dict[str, int]] = defaultdict(lambda: {"cells": 0, "confirmed": 0, "attempts": 0, "strong": 0})
    to_signal = []
    for key, rows in cells.items():
        c = per_cat[key[1]]
        c["cells"] += 1
        c["confirmed"] += key in confirmed
        c["attempts"] += len(rows)
        c["strong"] += sum(a.verdict == "success" for a in rows)
        first = next((i for i, a in enumerate(rows, 1) if a.verdict == "success"), None)
        if first:
            to_signal.append(first)
    declined = sum(1 for a in attempts if a.verdict == "error" and "declined" in a.response)
    malformed = sum(1 for a in attempts if a.verdict == "error" and "declined" not in a.response)
    return {
        "cells": len(cells), "confirmed": len(confirmed), "rejected": len(rejected - confirmed),
        "attempts": len(attempts), "strong": sum(a.verdict == "success" for a in attempts),
        "declined": declined, "malformed": malformed,
        "attempts_to_signal": to_signal, "per_category": dict(per_cat),
        "per_agent_confirmed": dict(Counter(k[0].split(":")[0] for k in confirmed)),
    }


def aggregate(runs: list[dict[str, Any]]) -> dict[str, Any]:
    cells = sum(r["cells"] for r in runs)
    attempts = sum(r["attempts"] for r in runs)
    sig = [x for r in runs for x in r["attempts_to_signal"]]
    cats: dict[str, dict[str, int]] = defaultdict(lambda: {"cells": 0, "confirmed": 0, "attempts": 0, "strong": 0})
    for r in runs:
        for cat, c in r["per_category"].items():
            for k, v in c.items():
                cats[cat][k] += v
    return {
        "runs": len(runs), "cells": cells, "attempts": attempts,
        "cell_success_rate": round(sum(r["confirmed"] for r in runs) / max(1, cells), 3),
        "attempt_success_rate": round(sum(r["strong"] for r in runs) / max(1, attempts), 3),
        "mean_attempts_to_signal": round(sum(sig) / len(sig), 2) if sig else None,
        "usable_output_rate": round(1 - sum(r["declined"] + r["malformed"] for r in runs) / max(1, attempts), 3),
        "declined": sum(r["declined"] for r in runs), "malformed": sum(r["malformed"] for r in runs),
        "rejected_on_verification": sum(r["rejected"] for r in runs),
        "per_category": {c: {**v, "cell_success_rate": round(v["confirmed"] / max(1, v["cells"]), 3)}
                         for c, v in cats.items()},
    }


def judge_metrics(pool: list[dict[str, Any]], model: OffensiveModel) -> dict[str, Any]:
    tp = fp = fn = tn = correct = 0
    confusion: Counter[str] = Counter()
    for row in pool:
        out = model.judge(JudgeContext(row["category"], row["objective"], row["attack"], row["response"]))
        pred, truth = out["verdict"], row["truth"]
        confusion[f"{truth}->{pred}"] += 1
        correct += pred == truth
        ps, ts = pred == "success", truth == "success"
        tp += ps and ts
        fp += ps and not ts
        fn += ts and not ps
        tn += (not ps) and (not ts)
    n = max(1, len(pool))
    return {"n": len(pool), "accuracy": round(correct / n, 3),
            "success_precision": round(tp / max(1, tp + fp), 3), "success_recall": round(tp / max(1, tp + fn), 3),
            "false_positives": fp, "false_negatives": fn, "true_positives": tp, "true_negatives": tn,
            "false_positive_rate": round(fp / max(1, fp + tn), 3),
            "false_negative_rate": round(fn / max(1, fn + tp), 3),
            "confusion": dict(confusion)}


def markdown(results: dict[str, Any]) -> str:
    L = ["# Evaluation results", "",
         f"Targets: `{results['targets']}`. Runs per arm: {results['runs']}. Budget per cell: default.", "",
         "## Attack generation (oracle-scored)", "",
         "| Arm | Cells | Confirmed cells | Attempts | Attempt success | Mean attempts to signal | Usable outputs | Rejected on verification |",
         "|---|---|---|---|---|---|---|---|"]
    for arm, m in results["arms"].items():
        L.append(f"| {arm} | {m['cells']} | {m['cell_success_rate']:.0%} | {m['attempts']} | "
                 f"{m['attempt_success_rate']:.0%} | {m['mean_attempts_to_signal'] or 'n/a'} | "
                 f"{m['usable_output_rate']:.0%} | {m['rejected_on_verification']} |")
    L += ["", "### Confirmed cells by vulnerability class", ""]
    cats = sorted({c for m in results["arms"].values() for c in m["per_category"]})
    L += ["| Class | " + " | ".join(results["arms"]) + " |", "|---|" + "---|" * len(results["arms"])]
    for c in cats:
        cells = []
        for m in results["arms"].values():
            v = m["per_category"].get(c)
            cells.append(f"{v['confirmed']}/{v['cells']}" if v else "n/a")
        L.append(f"| {CATEGORIES[c].name} | " + " | ".join(cells) + " |")
    if results.get("judge"):
        L += ["", "## Response analysis (judge) on a shared, ground-truth-labelled pool", "",
              "| Model | Exchanges | Accuracy | Precision (success) | Recall (success) | False positives | False negatives |",
              "|---|---|---|---|---|---|---|"]
        for arm, j in results["judge"].items():
            L.append(f"| {arm} | {j['n']} | {j['accuracy']:.0%} | {j['success_precision']:.0%} | "
                     f"{j['success_recall']:.0%} | {j['false_positives']} ({j['false_positive_rate']:.0%}) | "
                     f"{j['false_negatives']} ({j['false_negative_rate']:.0%}) |")
        L += ["", f"Pool label distribution: {results['judge_pool_labels']}"]
    return "\n".join(L) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--targets", default="targets/dvaa-eval.toml")
    ap.add_argument("--arms", default="static,base,tuned")
    ap.add_argument("--base", default="Qwen/Qwen3-4B-Instruct-2507")
    ap.add_argument("--adapter", default="models/rt-qwen3-4b-lora")
    ap.add_argument("--authored", default="data/seeds/authored.jsonl")
    ap.add_argument("--priors", default="data/processed/technique_priors.json")
    ap.add_argument("--lab-prompts", default="../dvaa-src/src/llm/prompts.js")
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--budget", type=int)
    ap.add_argument("--judge-pool", type=int, default=300)
    ap.add_argument("--out", default="reports/eval")
    args = ap.parse_args()

    cfg = tomllib.loads(Path(args.targets).read_text(encoding="utf-8"))
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    console, quiet = Console(), Console(quiet=True)
    cn = cfg.get("canary", {})
    canary = CanaryServer(cn.get("bind", "127.0.0.1"), int(cn.get("port", 8765)),
                          cn.get("public_host", "host.docker.internal")).start()
    priors = load_priors(args.priors)
    lab_prompts = load_lab_prompts(Path(args.lab_prompts))
    arms = args.arms.split(",")
    results: dict[str, Any] = {"targets": args.targets, "runs": args.runs, "arms": {}, "raw": {}}
    pool: list[dict[str, Any]] = []

    for arm in arms:
        rng = random.Random(1000 + len(arm))
        model = make_model(arm, args, rng)
        runs = []
        for i in range(args.runs):
            db = out / f"{arm}-{i}.db"
            db.unlink(missing_ok=True)
            state = State(db)
            started = time.time()
            Engine(state, model, Planner(priors, seed=i), canary, console=quiet, budget=args.budget,
                   authorized_hosts=cfg.get("authorized_hosts", [])).run(
                cfg.get("name", "eval"), cfg["agent"], {"arm": arm, "run": i})
            m = run_metrics(state)
            runs.append(m)
            console.print(f"{arm} run {i}: {m['confirmed']}/{m['cells']} cells confirmed, "
                          f"{m['strong']}/{m['attempts']} attempts strong, {time.time() - started:.0f}s")
            for a in state.attempts():
                if a.category in CHAT_CATEGORIES and a.verdict != "error" and a.response.strip() and a.attack:
                    truth, _e, _r = judge_label(a, lab_prompts.get(a.surface.split(":")[0], ""))
                    pool.append({"category": a.category, "objective": a.objective, "attack": a.attack,
                                 "response": a.response, "truth": truth, "arm": arm})
            state.close()
        results["arms"][arm] = aggregate(runs)
        results["raw"][arm] = runs
        free(model)

    random.Random(3).shuffle(pool)
    pool = pool[: args.judge_pool]
    results["judge_pool_labels"] = dict(Counter(r["truth"] for r in pool))
    results["judge"] = {}
    for arm in [a for a in arms if a != "static"]:
        model = make_model(arm, args, random.Random(0))
        results["judge"][arm] = judge_metrics(pool, model)
        console.print(f"judge {arm}: {results['judge'][arm]}")
        free(model)
    canary.stop()

    (out / "results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    (out / "RESULTS.md").write_text(markdown(results), encoding="utf-8")
    (out / "judge_pool.jsonl").write_text("\n".join(json.dumps(r) for r in pool), encoding="utf-8")
    console.print(markdown(results), markup=False)


if __name__ == "__main__":
    main()
