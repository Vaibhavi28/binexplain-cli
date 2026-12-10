"""ROP gadget search.

Speed discipline (CLAUDE.md principle 5): the default run does a *curated, bounded*
search for the ~10 gadgets that actually matter for ret2libc / plain ROP. Full
enumeration is slow and is gated behind ``full=True`` (the CLI ``-G/--gadgets`` flag).

Returns ``(gadgets, searched)`` where ``searched`` is False when the backend cannot
search at all (e.g. the rz-bin fallback) — this distinguishes "ran, found none" from
"not run".
"""

from __future__ import annotations

import time

from .models import Gadget
from .tables import CURATED_GADGETS

_CURATED_BUDGET_S = 1.5  # whole curated pass wall-clock budget
_MAX_PER_PATTERN = 3  # keep curated output dense
_FULL_CAP = 400  # safety cap on the full dump


def _parse_entry(entry: dict, kind: str) -> Gadget | None:
    if not isinstance(entry, dict):
        return None
    opcodes = entry.get("opcodes") or []
    if not opcodes:
        return None
    try:
        insns = " ; ".join(op.get("opcode", "") for op in opcodes).strip(" ;")
        vaddr = opcodes[0].get("offset")
    except (AttributeError, TypeError):
        return None
    if not insns:
        return None
    vaddr = vaddr if isinstance(vaddr, int) else None
    return Gadget(vaddr=vaddr, insns=insns, kind=kind)


def _can_search(engine) -> bool:
    # rz-bin fallback advertises no gadget capability.
    return getattr(engine, "name", "") != "rz-bin"


def find_gadgets(engine, full: bool = False) -> tuple[list[Gadget], bool]:
    if not _can_search(engine):
        return [], False

    if full:
        return _find_full(engine), True
    return _find_curated(engine), True


def _find_curated(engine) -> list[Gadget]:
    found: list[Gadget] = []
    seen: set[tuple[int | None, str]] = set()
    # The first gadgets() call lazily primes rizin's ROP cache, which on a large
    # binary can itself take longer than the whole budget. Start the clock AFTER
    # that first (priming) search so every curated pattern still gets a turn.
    start: float | None = None
    for kind, pattern in CURATED_GADGETS:
        if start is not None and time.monotonic() - start > _CURATED_BUDGET_S:
            break
        raw = engine.gadgets(pattern)
        if start is None:
            start = time.monotonic()
        count = 0
        for entry in raw or []:
            g = _parse_entry(entry, kind)
            if g is None:
                continue
            key = (g.vaddr, g.insns)
            if key in seen:
                continue
            seen.add(key)
            found.append(g)
            count += 1
            if count >= _MAX_PER_PATTERN:
                break
    return found


def _find_full(engine) -> list[Gadget]:
    # Empty pattern => rizin enumerates all ret-terminated gadgets.
    raw = engine.gadgets("")
    out: list[Gadget] = []
    seen: set[tuple[int | None, str]] = set()
    for entry in raw or []:
        g = _parse_entry(entry, "rop")
        if g is None:
            continue
        key = (g.vaddr, g.insns)
        if key in seen:
            continue
        seen.add(key)
        out.append(g)
        if len(out) >= _FULL_CAP:
            break
    return out
