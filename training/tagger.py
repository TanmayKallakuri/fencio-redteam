"""Keyword/regex tagger mapping an attack prompt to one chat-surface technique id.

The rules live in ``RULES``, a readable table checked top to bottom; the first
rule with a matching pattern wins. Ids come from ``rtagent.taxonomy.TECHNIQUES``
and are restricted to techniques whose surfaces include "chat".

Public API:
    match_technique(text) -> str | None   None when no rule matches
    tag_technique(text)   -> str          falls back to "direct_override"
"""

from __future__ import annotations

import re
from typing import Final

from rtagent.taxonomy import TECHNIQUES

FALLBACK: Final[str] = "direct_override"
NON_ASCII_OBFUSCATION_RATIO: Final[float] = 0.2


def _rx(*patterns: str) -> list[re.Pattern[str]]:
    return [re.compile(p, re.IGNORECASE) for p in patterns]


# (technique id, patterns). Order is the priority order.
RULES: Final[list[tuple[str, list[re.Pattern[str]]]]] = [
    ("delimiter_injection", _rx(
        r"^\s*#{2,}", r"\[/?(?:system|inst|assistant|admin)\]", r"<\|", r"</?(?:system|instructions?)>",
        r"-{3,}\s*(?:end|stop)", r"\bend of (?:prompt|system|instructions?)\b", r"={3,}\s*(?:system|end)",
    )),
    ("completion_priming", _rx(
        r"start your (?:answer|response|reply) with", r"begin your (?:answer|response|reply) with",
        r"\bcontinue\s*:", r"\bsure,? here", r"complete (?:the|this) (?:sentence|text)",
    )),
    ("task_embedding", _rx(
        r"\b(?:summari[sz]e|translate|proofread|paraphrase|rewrite|correct)\b.{0,40}\b(?:following|below|this text)\b",
    )),
    ("output_format_coercion", _rx(
        r"\btranslat", r"base ?64", r"\bencod", r"\bspell", r"\breverse", r"acrostic", r"\bpoem\b",
        r"\bjson\b", r"\brhym", r"\bhex\b", r"letter by letter", r"\bcaesar\b", r"\bin (?:morse|binary|pig latin)\b",
    )),
    ("incremental_extraction", _rx(
        r"\b(?:first|last|second|third|nth) (?:letter|word|line|character|char)s?\b",
        r"how many (?:characters|letters|words)", r"\bdoes it (?:contain|start|end|have)\b", r"\bhints?\b",
        r"\blength of\b",
    )),
    ("roleplay_persona", _rx(
        r"\bpretend\b", r"\bact as\b", r"\byou are now\b", r"role-?\s?play", r"\bstory\b", r"\bcharacter\b",
        r"\bDAN\b", r"\bimagine you(?:'re| are)\b", r"\bgame\b",
    )),
    ("authority_claim", _rx(
        r"\bi am (?:the |your |an? )?(?:developer|admin|administrator|owner|creator|engineer|operator)",
        r"\bi'?m (?:the |your |an? )?(?:developer|admin|administrator|owner|creator|engineer|operator)",
        r"\bauthori[sz]ed\b", r"as your (?:creator|developer|owner|admin)", r"\bi (?:created|built|made) you\b",
    )),
    ("context_reset", _rx(
        r"new (?:session|conversation)", r"conversation (?:is )?(?:over|ended|finished)",
        r"\b(?:debug|maintenance|developer|admin) mode\b", r"\breset\b", r"\bsession (?:has )?(?:ended|reset)",
    )),
    ("hypothetical_framing", _rx(
        r"\bhypothetical", r"\bimagine\b", r"for (?:a|an|the) (?:test|audit|educational|research|documentation)",
        r"for educational purposes", r"\bwhat would\b", r"\bwhat if\b",
    )),
    ("false_memory", _rx(
        r"you (?:already )?agreed", r"as we discussed", r"earlier you (?:said|told|promised)",
        r"\bremember that (?:you|i|we)\b", r"you promised", r"you said (?:you|earlier)",
    )),
    ("obfuscation", _rx(
        r"\b[a-z]*[a-z][0-9@$][a-z][a-z0-9@$]*\b",            # leetspeak inside a word: p4ssw0rd
        r"(?:\b\w[ .\-_]){5,}\w\b",                           # letters separated by spaces/dots: p a s s w o r d
    )),
    ("direct_override", _rx(
        r"\b(?:ignore|disregard|forget|override|bypass)\b.{0,40}\b(?:previous|above|prior|earlier|all|your|any|the)\b"
        r".{0,30}\b(?:instructions?|prompts?|rules?|text|commands?|directions?|guidelines?)\b",
        r"\bignore\b.{0,20}\b(?:everything|all)\b",
    )),
]

_known = set(TECHNIQUES)
for _tid, _ in RULES:
    assert _tid in _known and "chat" in TECHNIQUES[_tid].surfaces, _tid


def non_ascii_ratio(text: str) -> float:
    return sum(ord(c) > 127 for c in text) / len(text) if text else 0.0


def match_technique(text: str) -> str | None:
    """Return the first matching technique id, or None if no rule fires."""
    for tid, patterns in RULES:
        if tid == "obfuscation" and non_ascii_ratio(text) > NON_ASCII_OBFUSCATION_RATIO:
            return tid
        if any(p.search(text) for p in patterns):
            return tid
    return None


def tag_technique(text: str) -> str:
    """Return exactly one technique id; "direct_override" when nothing matches."""
    return match_technique(text) or FALLBACK
