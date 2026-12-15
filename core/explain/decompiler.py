"""Source decompiled pseudocode for the ``explain`` walkthrough.

We never write a decompiler (CLAUDE.md principle 1) — we source real pseudocode from an
existing engine and pick the best one available, in quality order:

1. rizin's ``pdg`` (the rz-ghidra plugin — the actual Ghidra decompiler) or ``pdc``
   (rizin's built-in pseudo-C), already open in the recon engine;
2. a full Ghidra distribution driven headless, as a slow last resort;
3. nothing — the caller degrades to the plain-language summary with an honest note.

The choice is made ONCE per binary (so we do not re-probe a missing plugin for every
function) and exposed through :class:`PseudocodeSource`. Everything degrades to "no
pseudocode" rather than raising (principle 6).
"""

from __future__ import annotations

import re

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def _clean_lines(text: str) -> list[str]:
    """ANSI-strip decompiler output into trimmed lines, with blank top/bottom removed."""
    lines = [_ANSI_RE.sub("", ln).rstrip() for ln in text.splitlines()]
    while lines and not lines[0].strip():
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    return lines


class PseudocodeSource:
    """Resolves pseudocode for functions from the best backend available for this binary.

    ``label`` is the human name of the chosen backend ("" if none). ``for_function`` maps a
    function entry address to its cleaned pseudocode lines, or None.
    """

    def __init__(self, label: str = "") -> None:
        self.label = label
        self._by_addr: dict[int, list[str]] = {}
        self._engine = None  # rizin engine, when the rizin path is chosen
        self._engine_tried: set[int] = set()

    # -- construction ---------------------------------------------------------
    @classmethod
    def resolve(cls, engine, path: str, probe_addr: int | None) -> PseudocodeSource:
        """Pick a backend by probing ``probe_addr`` (usually ``main``).

        Tries the open rizin engine first (fast, in-process). Only if rizin has no
        decompiler plugin AND a Ghidra install is present do we fall back to headless,
        which decompiles the whole binary in one bounded run.
        """
        decompile = getattr(engine, "decompile", None)
        if callable(decompile) and probe_addr is not None:
            try:
                probe = decompile(probe_addr)
            except Exception:
                probe = None
            if probe is not None:
                label, text = probe
                src = cls(label)
                src._engine = engine
                src._by_addr[probe_addr] = _clean_lines(text)
                src._engine_tried.add(probe_addr)
                return src

        # rizin had no decompiler; try Ghidra headless (slow, last resort).
        try:
            from core.engines import ghidra

            dump = ghidra.decompile_all(path)
        except Exception:
            dump = None
        if dump:
            src = cls(ghidra._LABEL)
            for addr, (_name, code) in dump.items():
                src._by_addr[addr] = _clean_lines(code)
            return src

        return cls("")  # no decompiler anywhere

    # -- lookup ---------------------------------------------------------------
    def for_function(self, addr: int | None) -> list[str] | None:
        if addr is None or not self.label:
            return None
        if addr in self._by_addr:
            return self._by_addr[addr] or None
        # Ghidra pre-populates every function; the rizin path decompiles lazily.
        if self._engine is not None and addr not in self._engine_tried:
            self._engine_tried.add(addr)
            try:
                got = self._engine.decompile(addr)
            except Exception:
                got = None
            lines = _clean_lines(got[1]) if got else []
            self._by_addr[addr] = lines
            return lines or None
        return None
