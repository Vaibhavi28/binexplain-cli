"""Probe what dynamic analysis the host actually supports — cheap and cached.

We never *assume* a capability: Phase 3 executes the target, and whether that is possible
depends on the box (gdb on PATH, ptrace policy, whether ASLR can be turned off without
privilege, whether angr imports). Each probe is cheap — no target is run here — so the
``analyze`` hot path can call it to decide what to offer without paying for it.
"""

from __future__ import annotations

import functools
import importlib.util
import shutil
import subprocess

from .models import DynamicCapabilities


def _probe_gdb() -> tuple[bool, str | None]:
    path = shutil.which("gdb")
    if path is None:
        return False, "gdb not on PATH (install gdb for redirect probing)"
    return True, path


def _ptrace_scope() -> int | None:
    """Read Yama's ptrace_scope, or None if the knob is absent (non-Yama kernel)."""
    try:
        with open("/proc/sys/kernel/yama/ptrace_scope") as fh:
            return int(fh.read().strip())
    except (OSError, ValueError):
        return None


def _probe_ptrace(gdb_ok: bool) -> tuple[bool, str | None]:
    # We only ever ptrace a child WE launch (gdb spawns the inferior). Yama lets a
    # tracer trace its own descendants at scope 0 and 1; scope 3 disables ptrace
    # entirely. We never attach to a foreign pid, so scope 2 (admin-only attach) is fine
    # for us too. Only scope 3 is a hard block.
    if not gdb_ok:
        return False, "no gdb to drive ptrace"
    scope = _ptrace_scope()
    if scope == 3:
        return False, "yama ptrace_scope=3 — ptrace fully disabled on this host"
    detail = "ptrace of own child allowed" + (
        f" (yama scope={scope})" if scope is not None else " (no Yama)"
    )
    return True, detail


def _probe_aslr_off() -> tuple[bool, str | None]:
    """Can we turn ASLR off per-process without privilege?

    ``setarch -R`` sets ``ADDR_NO_RANDOMIZE`` via personality(2); it needs no root. We
    functionally confirm it by running ``setarch -R true`` — if that exits 0 the
    personality call is permitted in this container.
    """
    setarch = shutil.which("setarch")
    if setarch is None:
        return False, "setarch not on PATH — runs will be ASLR-on (addresses vary)"
    true_bin = shutil.which("true") or "/bin/true"
    try:
        proc = subprocess.run(  # noqa: S603  fixed argv, no shell, trusted system bins
            [setarch, "-R", true_bin],
            capture_output=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"setarch -R failed to run ({exc.__class__.__name__})"
    if proc.returncode != 0:
        return False, "setarch -R returned non-zero — personality(ADDR_NO_RANDOMIZE) blocked"
    return True, "setarch -R (personality ADDR_NO_RANDOMIZE), no privilege needed"


def _probe_angr() -> tuple[bool, str | None]:
    # Do NOT import angr here — it is multi-second to import. find_spec is enough to
    # know it is installed; the leak-finder imports it lazily and still guards the import.
    if importlib.util.find_spec("angr") is None:
        return False, "angr not installed (pip install '.[symbolic]') — no symbolic leak-finder"
    return True, "angr importable"


@functools.lru_cache(maxsize=1)
def probe_dynamic_capabilities() -> DynamicCapabilities:
    """Cheap, cached capability probe for Phase 3."""
    gdb_ok, gdb_detail = _probe_gdb()
    ptrace_ok, ptrace_detail = _probe_ptrace(gdb_ok)
    aslr_ok, aslr_detail = _probe_aslr_off()
    angr_ok, angr_detail = _probe_angr()
    return DynamicCapabilities(
        gdb=gdb_ok,
        gdb_detail=gdb_detail,
        ptrace=ptrace_ok,
        ptrace_detail=ptrace_detail,
        aslr_off=aslr_ok,
        aslr_off_detail=aslr_detail,
        angr=angr_ok,
        angr_detail=angr_detail,
    )
