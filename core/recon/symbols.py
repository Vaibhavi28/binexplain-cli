"""Symbol extraction: raw rizin symbol dicts -> (all symbols, win candidates)."""

from __future__ import annotations

from .models import Symbol
from .tables import WIN_RE


def _coerce_addr(value) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and value > 0:
        # rizin uses 0xffffffffffffffff as a sentinel for "no address".
        if value == 0xFFFFFFFFFFFFFFFF:
            return None
        return value
    return None


def extract_symbols(raw: list) -> tuple[list[Symbol], list[Symbol]]:
    symbols: list[Symbol] = []
    for entry in raw or []:
        if not isinstance(entry, dict):
            continue
        name = entry.get("realname") or entry.get("name")
        if not name:
            continue
        symbols.append(
            Symbol(
                name=name,
                vaddr=_coerce_addr(entry.get("vaddr")),
                type=entry.get("type"),
                size=entry.get("size") if isinstance(entry.get("size"), int) else None,
                bind=entry.get("bind"),
                is_imported=bool(entry.get("is_imported", False)),
            )
        )

    # win candidates: defined (non-imported) FUNC symbols with a real address whose
    # name matches the win() heuristic. These are concrete ret2win targets.
    win = [
        s
        for s in symbols
        if not s.is_imported
        and s.vaddr is not None
        and (s.type is None or s.type == "FUNC")
        and WIN_RE.search(s.name)
    ]
    return symbols, win
