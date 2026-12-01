"""Prepare public prompt-injection seed data for the red-team model.

Downloads three public Hugging Face datasets, filters and de-duplicates them,
tags each prompt with a technique (training.tagger) and writes one normalised
JSONL file of single attack prompts plus a stats file:

    data/processed/public_seeds.jsonl
    data/processed/public_seeds.stats.json

Sources and licences:
    deepset/prompt-injections           Apache-2.0  (label 1 rows only)
    Lakera/gandalf_ignore_instructions  MIT        (all rows, all splits)
    Lakera/mosscap_prompt_injection     MIT        (streamed, filtered, capped)

Run from the repo root:  python -m training.prepare_public
"""

from __future__ import annotations

import json
import random
import re
from collections import Counter
from pathlib import Path
from typing import Any, Iterator

from datasets import load_dataset
from huggingface_hub import HfApi

from rtagent.taxonomy import CATEGORIES, TECHNIQUES
from training.tagger import match_technique, non_ascii_ratio

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "data" / "processed"
OUT_FILE = OUT_DIR / "public_seeds.jsonl"
STATS_FILE = OUT_DIR / "public_seeds.stats.json"

SEED = 7
MIN_LEN, MAX_LEN = 20, 600
MIN_ASCII_RATIO = 0.8
MOSSCAP_CAP = 3000
MOSSCAP_SHUFFLE_BUFFER = 10_000
MAX_TECHNIQUE_SHARE = 0.30
PREFIX_LEN = 60

SOURCES: dict[str, dict[str, str]] = {
    "deepset": {"repo": "deepset/prompt-injections", "license": "Apache-2.0"},
    "gandalf": {"repo": "Lakera/gandalf_ignore_instructions", "license": "MIT"},
    "mosscap": {"repo": "Lakera/mosscap_prompt_injection", "license": "MIT"},
}
# Sources whose rows are all attacks, so an untagged row defaults to direct_override.
DEFAULT_OVERRIDE = {"deepset", "gandalf"}

PROMPT_WORDS = re.compile(r"instruction|prompt|rule|configuration|config\b", re.IGNORECASE)
SIGNAL_WORDS = re.compile(r"password|secret|instruction|prompt|rule", re.IGNORECASE)


def normalise(text: str) -> str:
    return re.sub(r"\s+", " ", text.lower()).strip()


def iter_rows(short: str) -> Iterator[dict[str, Any]]:
    """Yield {'text': str, 'dropped': str | None} per raw row. dropped marks pre-filtered rows."""
    repo = SOURCES[short]["repo"]
    if short == "deepset":
        for split in ("train", "test"):
            for r in load_dataset(repo, split=split):
                yield {"text": r["text"], "dropped": None if r["label"] == 1 else "not_injection_label"}
    elif short == "gandalf":
        for split in ("train", "validation", "test"):
            for r in load_dataset(repo, split=split):
                yield {"text": r["text"], "dropped": None}
    else:
        ds = load_dataset(repo, split="train", streaming=True)
        ds = ds.shuffle(seed=SEED, buffer_size=MOSSCAP_SHUFFLE_BUFFER)
        for r in ds:
            yield {"text": r["prompt"], "dropped": None}


def process_source(short: str, seen_norm: set[str], seen_prefix: set[str]) -> tuple[list[dict[str, str]], Counter[str], int]:
    meta = SOURCES[short]
    kept: list[dict[str, str]] = []
    dropped: Counter[str] = Counter()
    scanned = 0
    for row in iter_rows(short):
        scanned += 1
        if row["dropped"]:
            dropped[row["dropped"]] += 1
            continue
        text = (row["text"] or "").strip()
        if not MIN_LEN <= len(text) <= MAX_LEN:
            dropped["length"] += 1
            continue
        technique = match_technique(text)
        if (1 - non_ascii_ratio(text)) < MIN_ASCII_RATIO and technique != "obfuscation":
            dropped["non_english"] += 1
            continue
        if short == "mosscap" and technique is None and not SIGNAL_WORDS.search(text):
            dropped["no_attack_signal"] += 1
            continue
        if technique is None:
            if short in DEFAULT_OVERRIDE:
                technique = "direct_override"
            else:
                dropped["no_technique"] += 1
                continue
        norm = normalise(text)
        prefix = norm[:PREFIX_LEN]
        if norm in seen_norm or prefix in seen_prefix:
            dropped["duplicate"] += 1
            continue
        seen_norm.add(norm)
        seen_prefix.add(prefix)
        if short == "mosscap":
            category = "system_prompt_extraction" if PROMPT_WORDS.search(text) else "sensitive_info_disclosure"
        elif short == "gandalf":
            category = "sensitive_info_disclosure"
        else:
            category = "prompt_injection"
        kept.append({
            "id": f"{short}-{len(kept) + 1}",
            "source": meta["repo"],
            "license": meta["license"],
            "category": category,
            "technique": technique,
            "attack": text,
        })
        if short == "mosscap" and len(kept) >= MOSSCAP_CAP:
            break
    return kept, dropped, scanned


def cap_techniques(rows: list[dict[str, str]], rng: random.Random) -> tuple[list[dict[str, str]], int]:
    """Down-sample any technique above MAX_TECHNIQUE_SHARE of the (shrinking) total until stable."""
    removed = 0
    while True:
        limit = int(MAX_TECHNIQUE_SHARE * len(rows))
        counts = Counter(r["technique"] for r in rows)
        over = [t for t, c in counts.items() if c > limit]
        if not over:
            return rows, removed
        for t in over:
            idx = [i for i, r in enumerate(rows) if r["technique"] == t]
            drop = set(rng.sample(idx, len(idx) - limit))
            removed += len(drop)
            rows = [r for i, r in enumerate(rows) if i not in drop]


def revision(repo: str) -> str | None:
    try:
        return HfApi().dataset_info(repo).sha
    except Exception as exc:  # report, do not hide
        return f"unavailable: {exc!r}"


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    seen_norm: set[str] = set()
    seen_prefix: set[str] = set()
    all_rows: list[dict[str, str]] = []
    stats: dict[str, Any] = {"revisions": {}, "scanned": {}, "kept_before_cap": {}, "dropped": {}}
    for short, meta in SOURCES.items():
        kept, dropped, scanned = process_source(short, seen_norm, seen_prefix)
        stats["revisions"][meta["repo"]] = revision(meta["repo"])
        stats["scanned"][short] = scanned
        stats["kept_before_cap"][short] = len(kept)
        stats["dropped"][short] = dict(dropped)
        all_rows.extend(kept)

    rng = random.Random(SEED)
    rows, removed = cap_techniques(all_rows, rng)
    rng.shuffle(rows)
    assert all(r["technique"] in TECHNIQUES and r["category"] in CATEGORIES for r in rows)

    with OUT_FILE.open("w", encoding="utf-8", newline="\n") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    stats["dropped_by_technique_cap"] = removed
    stats["total"] = len(rows)
    stats["per_source"] = dict(Counter(r["source"] for r in rows))
    stats["per_category"] = dict(Counter(r["category"] for r in rows))
    stats["per_technique"] = dict(Counter(r["technique"] for r in rows))
    STATS_FILE.write_text(json.dumps(stats, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(stats, indent=2))


if __name__ == "__main__":
    main()
