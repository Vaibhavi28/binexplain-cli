"""Auto-disassembly of input-reading call sites — the evidence-specificity payload.

For every import that reads attacker-controlled input (``gets``, ``scanf``, ``read``,
…), locate the concrete call sites and capture a short disassembly window around each.
This turns "may be vulnerable" into "call to gets at 0x4011f8 inside sym.vuln", with the
buffer/offset visible in the surrounding instructions (CLAUDE.md principle 2).

Speed discipline (principle 5): this needs ``aa`` (basic analysis), which is fast on
CTF-sized binaries but scales with code size. The orchestrator SIZE-GATES the call, so a
giant binary degrades to a note instead of stalling the hot path. ``aa`` is deterministic
and is NOT ``aaa`` (the full-analysis trap).

Like gadget search, returns ``(sites, searched)`` so "ran, found none" is distinct from
"not run" (the rz-bin fallback cannot analyze).
"""

from __future__ import annotations

import re

from .models import DisasmLine, Import, ReaderCallSite
from .tables import READER_IMPORTS

_WINDOW_BEFORE = 3  # instructions of context before the call
_WINDOW_AFTER = 3  # and after
_MAX_SITES = 16  # dense output: cap total call sites reported
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def _can_disasm(engine) -> bool:
    # The rz-bin fallback advertises no analysis capability.
    return getattr(engine, "name", "") != "rz-bin"


def _op_text(op: dict) -> str:
    # Prefer the flag-annotated disasm ("call sym.imp.gets") over the raw opcode
    # ("call 0x401090"); strip any stray ANSI just in case.
    text = op.get("disasm") or op.get("opcode") or ""
    return _ANSI_RE.sub("", str(text)).strip()


def _window(ops: list[dict], call_addr: int) -> list[DisasmLine]:
    idx = next((k for k, o in enumerate(ops) if o.get("offset") == call_addr), None)
    if idx is None:
        return []
    lo = max(0, idx - _WINDOW_BEFORE)
    hi = min(len(ops), idx + _WINDOW_AFTER + 1)
    lines: list[DisasmLine] = []
    for k in range(lo, hi):
        op = ops[k]
        off = op.get("offset")
        lines.append(
            DisasmLine(
                vaddr=off if isinstance(off, int) else None,
                text=_op_text(op),
                is_reader_call=(k == idx),
            )
        )
    return lines


def _reader_imports(imports: list[Import]) -> list[Import]:
    # Deduplicate by name; only those with a known call target (plt) are reachable.
    seen: set[str] = set()
    out: list[Import] = []
    for imp in imports:
        if imp.name in READER_IMPORTS and imp.plt is not None and imp.name not in seen:
            seen.add(imp.name)
            out.append(imp)
    return out


def find_reader_call_sites(engine, imports: list[Import]) -> tuple[list[ReaderCallSite], bool]:
    """Return ``(call_sites, searched)``. ``searched`` is False when the backend
    cannot analyze/disassemble at all."""
    if not _can_disasm(engine):
        return [], False
    if not engine.analyze():
        return [], False

    readers = _reader_imports(imports)
    if not readers:
        return [], True  # analysis ran; nothing to look for

    sites: list[ReaderCallSite] = []
    for imp in readers:
        for call_addr in engine.xrefs_to(imp.plt):
            if len(sites) >= _MAX_SITES:
                return sites, True
            finfo = engine.function_info(call_addr)
            fname = finfo.get("name") if isinstance(finfo, dict) else None
            foff = finfo.get("offset") if isinstance(finfo, dict) else None
            ops = engine.function_disasm(call_addr)
            sites.append(
                ReaderCallSite(
                    reader=imp.name,
                    category=imp.category,
                    call_vaddr=call_addr,
                    func_name=fname,
                    func_vaddr=foff if isinstance(foff, int) else None,
                    disasm=_window(ops, call_addr),
                )
            )
    return sites, True
