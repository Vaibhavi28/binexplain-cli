"""Interesting-string extraction: raw rizin string dicts -> categorized subset.

Only categorized strings are kept — dense output, not the raw dump (CLAUDE.md: dense).
"""

from __future__ import annotations

from .models import InterestingString
from .tables import categorize_string


def _coerce_addr(value) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and value > 0:
        return value
    return None


def extract_strings(raw: list) -> list[InterestingString]:
    out: list[InterestingString] = []
    for entry in raw or []:
        if not isinstance(entry, dict):
            continue
        value = entry.get("string")
        if not value:
            continue
        category = categorize_string(value)
        if category is None:
            continue
        out.append(
            InterestingString(
                value=value,
                vaddr=_coerce_addr(entry.get("vaddr")),
                paddr=_coerce_addr(entry.get("paddr")),
                section=entry.get("section"),
                category=category,
            )
        )
    return out
