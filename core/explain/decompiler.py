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


# rizin decorates names with a kind prefix (``sym.``, ``sym.imp.``, ``fcn.`` …); Ghidra uses
# the bare name. Strip the prefix so the two agree on ``main`` / ``gets`` / ``win`` etc.
_NAME_PREFIXES = ("sym.imp.", "sym.", "imp.", "dbg.", "flirt.", "fcn.", "loc.", "func.")


def _norm_name(name: object) -> str:
    if not name:
        return ""
    n = str(name).strip()
    for pre in _NAME_PREFIXES:
        if n.startswith(pre):
            return n[len(pre):]
    return n


def _rebase_delta(dump: dict[int, tuple[str, str]], engine) -> int | None:
    """Offset to subtract from Ghidra addresses to reach the engine's address space.

    Ghidra loads a PIE/relocatable binary at its own image base (e.g. 0x100000), so its
    function entry addresses are shifted from the ones the recon engine reports (base 0).
    We recover the constant shift by matching function *names* shared between the two and
    taking the most common ``ghidra_addr - engine_addr`` — robust to a stray mismatch, and
    exactly 0 for a non-PIE binary whose addresses already line up. Returns None when no
    named function is shared (e.g. a fully stripped binary), meaning we cannot align at all.
    """
    try:
        efuncs = engine.functions()
    except Exception:
        efuncs = []
    name_to_addr: dict[str, int] = {}
    for f in efuncs:
        if not isinstance(f, dict):
            continue
        addr = f.get("offset")
        norm = _norm_name(f.get("name"))
        if isinstance(addr, int) and norm and norm not in name_to_addr:
            name_to_addr[norm] = addr
    counts: dict[int, int] = {}
    for gaddr, (gname, _code) in dump.items():
        eaddr = name_to_addr.get(_norm_name(gname))
        if eaddr is not None:
            delta = gaddr - eaddr
            counts[delta] = counts.get(delta, 0) + 1
    if not counts:
        return None
    return max(counts, key=lambda d: counts[d])


def _ingest_ghidra(dump: dict[int, tuple[str, str]], engine) -> dict[int, list[str]]:
    """Rebase Ghidra's ``{addr: (name, code)}`` into the engine's address space.

    Returns ``{engine_addr: cleaned_lines}``, or ``{}`` when the addresses cannot be aligned
    (so the caller can refuse to claim the backend rather than show an empty body).
    """
    delta = _rebase_delta(dump, engine)
    if delta is None:
        return {}
    return {gaddr - delta: _clean_lines(code) for gaddr, (_name, code) in dump.items()}


class PseudocodeSource:
    """Resolves pseudocode for functions from the best backend available for this binary.

    ``label`` is the human name of the chosen backend ("" if none). ``for_function`` maps a
    function entry address to its cleaned pseudocode lines, or None.
    """

    def __init__(self, label: str = "") -> None:
        self.label = label
        # Set when a decompiler backend ran but produced nothing we could use for THIS
        # binary (e.g. Ghidra output that could not be aligned to the engine's addresses).
        # ``label`` stays empty in that case — we never claim a backend we can't show —
        # but the caller reads this to print an honest, specific note (principle 6).
        self.unusable_backend: str | None = None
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
            by_addr = _ingest_ghidra(dump, engine)
            if by_addr:
                src = cls(ghidra._LABEL)
                src._by_addr = by_addr
                return src
            # Ghidra decompiled, but none of its functions could be aligned to the engine's
            # address space. Refuse to claim the backend with an empty body (that would be
            # the false "ghidra-headless" signal the bug report flags); surface it honestly.
            src = cls("")
            src.unusable_backend = ghidra._LABEL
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
