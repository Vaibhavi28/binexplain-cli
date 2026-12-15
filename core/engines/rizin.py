"""rizin-backed recon engines.

Two backends behind one interface:

* ``RzPipeEngine`` — preferred when the ``rzpipe`` Python module is importable. Opens
  the binary analysis-free (NO ``aaa`` — that is the slow trap we avoid in the hot path)
  and also unlocks ROP gadget search via rizin's ``/Rj`` command.
* ``RzBinEngine`` — a ``rz-bin`` subprocess fallback that works with only the rizin
  system package installed. Facts only; no gadget search.

Both normalize ``info()`` to ``{"bin": {...}, "core": {...}}``. Every query swallows its
own failure and returns an empty container; failures never propagate to the orchestrator.

Security: target binaries are UNTRUSTED. We never execute them — rizin/rz-bin only parse
them statically, the path is always passed as an argument (never through a shell), and
subprocess calls are bounded by a timeout.
"""

from __future__ import annotations

import json
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager

from .base import EngineUnavailable, ReconEngine, probe_engines

_SUBPROCESS_TIMEOUT = 20  # seconds; static parsing of a single file is quick


def _normalize_info(bin_dict: dict, core_dict: dict | None = None) -> dict:
    """Return the common ``{"bin": ..., "core": ...}`` shape."""
    core = dict(core_dict or {})
    if "format" not in core:
        cls = bin_dict.get("class")
        bits = bin_dict.get("bits")
        if cls:
            core["format"] = str(cls).lower()
        elif bits:
            core["format"] = f"elf{bits}"
    return {"bin": bin_dict, "core": core}


class RzPipeEngine:
    name = "rzpipe"

    def __init__(self, path: str) -> None:
        import rzpipe  # local import: only when this backend is actually used

        # -2 silences stderr. No analysis flag => facts stay in the hot path.
        self._rz = rzpipe.open(path, flags=["-2"])
        self._rop_primed = False

    def _cmdj(self, cmd: str, default):
        try:
            out = self._rz.cmdj(cmd)
            return out if out is not None else default
        except Exception:
            return default

    def info(self) -> dict:
        ij = self._cmdj("ij", {}) or {}
        bin_dict = ij.get("bin") or {}
        if not bin_dict:
            return {}
        return _normalize_info(bin_dict, ij.get("core"))

    def imports(self) -> list:
        return self._cmdj("iij", []) or []

    def symbols(self) -> list:
        return self._cmdj("isj", []) or []

    def sections(self) -> list:
        return self._cmdj("iSj", []) or []

    def strings(self) -> list:
        return self._cmdj("izj", []) or []  # data sections only (fast, low-noise)

    def _prime_rop(self) -> None:
        # rizin builds its ROP-gadget cache lazily: the FIRST ROP search on a
        # fresh session returns null while the cache is populated, and only
        # later searches see gadgets. Prime once so every real query (curated
        # patterns or the full dump) is deterministic. The priming result is
        # discarded; the side effect — a populated cache — is what we want.
        if self._rop_primed:
            return
        try:
            self._rz.cmdj("/Rj")
        except Exception:
            pass
        self._rop_primed = True

    def gadgets(self, pattern: str) -> list:
        # /Rj <pattern> is analysis-free and fast for a specific pattern.
        # An empty pattern means "enumerate all": it must be the bare "/Rj"
        # command — "/Rj " (trailing space) is a malformed filter that rizin
        # answers with null, yielding zero gadgets.
        self._prime_rop()
        cmd = f"/Rj {pattern}".rstrip()
        return self._cmdj(cmd, []) or []

    def analyze(self) -> bool:
        # "aa" is basic analysis (functions + refs) — fast on CTF-sized binaries.
        # NOT "aaa": full analysis is the slow trap the caller size-gates against.
        try:
            self._rz.cmd("e scr.color=0")  # keep disasm text ANSI-free
            self._rz.cmd("aa")
            return True
        except Exception:
            return False

    def xrefs_to(self, addr: int) -> list[int]:
        data = self._cmdj(f"axtj @ {addr}", []) or []
        out: list[int] = []
        for x in data:
            if isinstance(x, dict) and isinstance(x.get("from"), int):
                out.append(x["from"])
        return out

    def functions(self) -> list[dict]:
        """All analyzed functions (needs a prior ``aa``); [] if analysis has not run."""
        data = self._cmdj("aflj", [])
        return [f for f in data if isinstance(f, dict)] if isinstance(data, list) else []

    def function_info(self, addr: int) -> dict:
        data = self._cmdj(f"afij @ {addr}", [])
        if isinstance(data, list) and data and isinstance(data[0], dict):
            return data[0]
        if isinstance(data, dict):
            return data
        return {}

    def function_disasm(self, addr: int) -> list[dict]:
        data = self._cmdj(f"pdfj @ {addr}", {}) or {}
        ops = data.get("ops") if isinstance(data, dict) else None
        return [o for o in ops if isinstance(o, dict)] if isinstance(ops, list) else []

    # Preference order for decompiler plugins: rz-ghidra (the real Ghidra decompiler,
    # highest quality) then rizin's built-in "pdc" pseudo-C. Each is optional and only
    # present if the plugin is installed; a missing command simply yields nothing and we
    # fall through. Never raises (engine contract).
    _DECOMPILERS = (("pdg", "rz-ghidra (pdg)"), ("pdc", "rizin (pdc)"))

    def decompile(self, addr: int) -> tuple[str, str] | None:
        for cmd, label in self._DECOMPILERS:
            try:
                out = self._rz.cmd(f"{cmd} @ {addr}")
            except Exception:
                out = None
            if out and out.strip():
                return label, out
        return None

    def close(self) -> None:
        try:
            self._rz.quit()
        except Exception:
            pass


class RzBinEngine:
    name = "rz-bin"

    def __init__(self, rzbin_path: str, target: str) -> None:
        self._bin = rzbin_path
        self._target = target

    def _run(self, flag: str):
        try:
            proc = subprocess.run(  # noqa: S603 - fixed argv, no shell, untrusted path is a plain arg
                [self._bin, "-j", flag, self._target],
                capture_output=True,
                timeout=_SUBPROCESS_TIMEOUT,
                check=False,
            )
            if proc.returncode != 0 or not proc.stdout:
                return None
            return json.loads(proc.stdout)
        except (subprocess.SubprocessError, json.JSONDecodeError, OSError):
            return None

    def info(self) -> dict:
        data = self._run("-I")
        if not data:
            return {}
        bin_dict = data.get("info") if isinstance(data, dict) else None
        if not bin_dict or not bin_dict.get("arch"):
            return {}
        return _normalize_info(bin_dict)

    def imports(self) -> list:
        data = self._run("-i")
        return (data or {}).get("imports", []) if isinstance(data, dict) else []

    def symbols(self) -> list:
        data = self._run("-s")
        if isinstance(data, dict):
            return data.get("symbols", [])
        return data if isinstance(data, list) else []

    def sections(self) -> list:
        data = self._run("-S")
        if isinstance(data, dict):
            return data.get("sections", [])
        return data if isinstance(data, list) else []

    def strings(self) -> list:
        data = self._run("-z")
        if isinstance(data, dict):
            return data.get("strings", [])
        return data if isinstance(data, list) else []

    def gadgets(self, pattern: str) -> list:
        return []  # rz-bin cannot search gadgets; orchestrator records a note

    # rz-bin is a static bin-parser: no code analysis / disassembly.
    def analyze(self) -> bool:
        return False

    def xrefs_to(self, addr: int) -> list[int]:
        return []

    def functions(self) -> list[dict]:
        return []

    def function_info(self, addr: int) -> dict:
        return {}

    def function_disasm(self, addr: int) -> list[dict]:
        return []

    def decompile(self, addr: int) -> tuple[str, str] | None:
        return None  # rz-bin is a static bin-parser: no decompiler

    def close(self) -> None:
        return None


@contextmanager
def open_engine(path: str, *, prefer: str | None = None) -> Iterator[ReconEngine]:
    """Yield the best available engine, guaranteeing it is closed afterwards.

    Preference order: rzpipe (richest) then rz-bin. ``prefer`` can force a backend
    (``"rz-bin"`` / ``"rzpipe"``); it falls through if that backend is unavailable.
    Raises :class:`EngineUnavailable` if nothing usable is installed.
    """
    probe = probe_engines()
    engine: ReconEngine | None = None

    want_rzbin_first = prefer == "rz-bin"
    if probe.rzpipe and not want_rzbin_first:
        try:
            engine = RzPipeEngine(path)
        except Exception:
            engine = None
    if engine is None and probe.rzbin_bin is not None:
        engine = RzBinEngine(probe.rzbin_bin, path)
    if engine is None and probe.rzpipe:  # rz-bin was preferred but missing
        try:
            engine = RzPipeEngine(path)
        except Exception:
            engine = None

    if engine is None:
        raise EngineUnavailable(
            "no rizin backend available; install the 'rizin' package "
            "and/or 'pip install rzpipe'"
        )
    try:
        yield engine
    finally:
        engine.close()
