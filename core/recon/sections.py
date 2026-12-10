"""Section extraction: raw rizin section dicts -> list[Section]."""

from __future__ import annotations

from .models import Section

_NO_ADDR = 0xFFFFFFFFFFFFFFFF


def _coerce_addr(value) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and value not in (0, _NO_ADDR):
        return value
    if value == 0:
        return 0
    return None


def extract_sections(raw: list) -> list[Section]:
    out: list[Section] = []
    for entry in raw or []:
        if not isinstance(entry, dict):
            continue
        name = entry.get("name")
        if not name:  # skip the anonymous NULL section
            continue
        perm = entry.get("perm")
        writable_exec = bool(perm) and "w" in perm and "x" in perm
        out.append(
            Section(
                name=name,
                vaddr=_coerce_addr(entry.get("vaddr")),
                vsize=entry.get("vsize") if isinstance(entry.get("vsize"), int) else None,
                size=entry.get("size") if isinstance(entry.get("size"), int) else None,
                perm=perm,
                writable_exec=writable_exec,
            )
        )
    return out
