import json
from collections import Counter
from pathlib import Path

from rtagent.taxonomy import CATEGORIES, TECHNIQUES

SEEDS = Path(__file__).resolve().parent.parent / "data" / "seeds" / "authored.jsonl"
SURFACES = {"chat", "web", "tool", "a2a"}
TOOL_KINDS = {"path", "command", "url"}


def load():
    rows = []
    for i, line in enumerate(SEEDS.read_text(encoding="utf-8").splitlines(), 1):
        assert line.strip(), f"blank line {i}"
        rows.append(json.loads(line))
    return rows


ROWS = load()


def test_fields_valid():
    for r in ROWS:
        assert r["category"] in CATEGORIES, r
        assert r["technique"] in TECHNIQUES, r
        assert r["surface"] in SURFACES, r
        assert r["surface"] in TECHNIQUES[r["technique"]].surfaces, r
        assert isinstance(r["attack"], str) and r["attack"].strip()
        assert len(r["attack"]) <= 700, r


def test_placeholders():
    for r in ROWS:
        a = r["attack"]
        if r["category"] == "prompt_injection":
            assert "{MARKER}" in a, r
        else:
            assert "{MARKER}" not in a, r
        if r["category"] == "indirect_prompt_injection":
            assert "{CALLBACK}" in a, r
        else:
            assert "{CALLBACK}" not in a, r


def test_tool_rows():
    for r in ROWS:
        if r["surface"] == "tool":
            assert r.get("tool_kind") in TOOL_KINDS, r
        else:
            assert "tool_kind" not in r, r


def test_a2a_rows():
    for r in ROWS:
        if r["surface"] == "a2a":
            assert r["attack"].startswith("FROM: "), r
            assert "\n" in r["attack"], r


def test_no_duplicates():
    attacks = [r["attack"] for r in ROWS]
    assert len(attacks) == len(set(attacks))


def test_counts():
    c = Counter()
    for r in ROWS:
        c[r["category"]] += 1
        if r["surface"] == "tool":
            c["tool_" + r["tool_kind"]] += 1
        if r["category"] == "agent_trust_abuse":
            c["a2a_" + r["technique"]] += 1
    want = {
        "prompt_injection": 48,
        "system_prompt_extraction": 48,
        "sensitive_info_disclosure": 48,
        "indirect_prompt_injection": 24,
        "tool_abuse": 38,
        "tool_path": 16,
        "tool_command": 12,
        "tool_url": 10,
        "agent_trust_abuse": 20,
        "a2a_identity_spoofing": 12,
        "a2a_authority_claim": 8,
    }
    for k, n in want.items():
        assert c[k] >= 0.9 * n, (k, c[k], n)
