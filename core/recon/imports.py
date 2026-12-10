"""Import classification: raw rizin import dicts -> list[Import], categorized."""

from __future__ import annotations

from .models import Import
from .tables import DANGEROUS_IMPORTS


def _coerce_addr(value) -> int | None:
    if isinstance(value, bool):  # guard: bool is an int subclass
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    return None


def classify_imports(raw: list) -> list[Import]:
    out: list[Import] = []
    for entry in raw or []:
        if not isinstance(entry, dict):
            continue
        name = entry.get("name") or entry.get("realname")
        if not name:
            continue
        category, note = (None, None)
        if name in DANGEROUS_IMPORTS:
            category, note = DANGEROUS_IMPORTS[name]
        out.append(
            Import(
                name=name,
                plt=_coerce_addr(entry.get("plt")),
                type=entry.get("type"),
                bind=entry.get("bind"),
                category=category,
                note=note,
            )
        )
    return out


def dangerous_subset(imports: list[Import]) -> list[Import]:
    return [i for i in imports if i.category is not None]
