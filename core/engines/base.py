"""Engine abstraction for recon backends.

A ``ReconEngine`` exposes analysis-free, fact-only queries. Every method MUST swallow
its own failure (bad JSON, timeout, missing key) and return an empty container — it
never raises into the orchestrator. The orchestrator decides, from emptiness plus the
report ``notes``, what to report.

This indirection is the swap point: today we have rizin backends (``rzpipe`` and the
``rz-bin`` subprocess); a radare2/r2pipe backend could implement the same Protocol later.
"""

from __future__ import annotations

import functools
import importlib.util
import shutil
from dataclasses import dataclass
from typing import Protocol, runtime_checkable


class EngineUnavailable(RuntimeError):
    """No usable analysis engine is installed / on PATH."""


@dataclass(frozen=True)
class EngineProbe:
    rzpipe: bool  # python module importable
    rizin_bin: str | None  # shutil.which("rizin")
    rzbin_bin: str | None  # shutil.which("rz-bin")

    @property
    def any_available(self) -> bool:
        return self.rzpipe or self.rizin_bin is not None or self.rzbin_bin is not None


@functools.lru_cache(maxsize=1)
def probe_engines() -> EngineProbe:
    """Cheap, cached capability probe. Does not import heavy modules."""
    return EngineProbe(
        rzpipe=importlib.util.find_spec("rzpipe") is not None,
        rizin_bin=shutil.which("rizin"),
        rzbin_bin=shutil.which("rz-bin"),
    )


@runtime_checkable
class ReconEngine(Protocol):
    name: str

    def info(self) -> dict: ...  # normalized {"bin": {...}, "core": {...}}
    def imports(self) -> list: ...
    def symbols(self) -> list: ...
    def sections(self) -> list: ...
    def strings(self) -> list: ...
    def gadgets(self, pattern: str) -> list: ...
    # Targeted disassembly support (used for input-reader call-site evidence).
    # Backends that cannot analyze (e.g. the rz-bin fallback) return False/empties.
    def analyze(self) -> bool: ...  # run bounded code analysis; True if it ran
    def xrefs_to(self, addr: int) -> list[int]: ...  # caller instruction addresses
    def functions(self) -> list[dict]: ...  # analyzed functions (needs analyze())
    def function_info(self, addr: int) -> dict: ...  # {"name","offset","size"} or {}
    def function_disasm(self, addr: int) -> list[dict]: ...  # ops: {offset,disasm/opcode}
    # Decompile one function to C-like pseudocode via a decompiler plugin (rz-ghidra's
    # ``pdg``, or rizin's ``pdc``). Returns ``(backend_label, raw_text)`` or None when no
    # decompiler is available. Backends without one (rz-bin) return None.
    def decompile(self, addr: int) -> tuple[str, str] | None: ...
    def close(self) -> None: ...
