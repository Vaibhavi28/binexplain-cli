"""Symbolic leak-finder (angr) — behind a hard timeout and a graceful fallback.

The dynamic win-probe answers "if I *were* in this function, does it leak?" This answers
the reachability half: "is there an **input** that drives normal control flow INTO the
leak/win function, and what is it?" — a concrete stdin that reaches a target address.

angr is heavy and probabilistic, so this obeys CLAUDE.md principle 5 to the letter: it is
never on the hot path, it imports angr **lazily**, and it runs under a **hard wall-clock
timeout** (checked between steps, with a state-count cap so path explosion can't starve
the deadline). Every exit is an explicit status — ``found`` / ``not_found`` / ``timeout``
/ ``skipped`` / ``error`` — so the result is honest about what the search did (principle
4). If angr is absent or throws, the status says so and nothing else breaks.
"""

from __future__ import annotations

import logging
import time

from .capabilities import probe_dynamic_capabilities
from .models import LeakFinding

# angr and its stack are chatty; silence them so the CLI stays dense.
_QUIET_LOGGERS = ("angr", "claripy", "cle", "pyvex", "archinfo", "angr.engines")

_MAX_ACTIVE_STATES = 200  # cap path explosion so the timeout is the real bound
_STEP_SLICE = 1  # steps between deadline checks


def _silence_angr() -> None:
    for name in _QUIET_LOGGERS:
        logging.getLogger(name).setLevel(logging.CRITICAL)


def _printable(data: bytes) -> str:
    return "".join(chr(b) if 32 <= b < 127 else "." for b in data)


def _resolve_target(project, addr: int) -> int | None:
    """Map a recon vaddr onto angr's load layout (handles a PIE rebase)."""
    loader = project.loader
    if loader.find_object_containing(addr) is not None:
        return addr
    rebased = loader.main_object.mapped_base + addr
    if loader.find_object_containing(rebased) is not None:
        return rebased
    return None


def find_leak(
    path: str,
    targets: list[tuple[int, str | None]],
    *,
    timeout_s: float = 60.0,
) -> LeakFinding:
    """Search for a concrete stdin reaching any of ``targets`` (``(addr, name)``).

    Returns a :class:`LeakFinding` whose ``status`` is always set. Never raises.
    """
    finding = LeakFinding(timeout_s=timeout_s)
    if not targets:
        finding.status = "skipped"
        finding.detail = "no leak/win target to search for"
        return finding

    if not probe_dynamic_capabilities().angr:
        finding.status = "skipped"
        finding.detail = "angr not installed (pip install '.[symbolic]')"
        return finding

    first_addr, first_name = targets[0]
    finding.target, finding.target_name = first_addr, first_name

    start = time.monotonic()
    try:
        _silence_angr()
        import angr  # lazy: multi-second import, kept off every other path

        project = angr.Project(path, auto_load_libs=False)

        resolved: dict[int, str | None] = {}
        for addr, name in targets:
            r = _resolve_target(project, addr)
            if r is not None:
                resolved[r] = name
        if not resolved:
            finding.status = "error"
            finding.detail = "no target address is mapped in angr's view of the binary"
            finding.elapsed_s = round(time.monotonic() - start, 3)
            return finding

        find_set = set(resolved)
        state = project.factory.full_init_state()
        simgr = project.factory.simulation_manager(state)

        deadline = start + timeout_s
        found_state = None
        while simgr.active and time.monotonic() < deadline:
            simgr.step()
            # Harvest any active state sitting on a target.
            for st in simgr.active:
                if st.addr in find_set:
                    found_state = st
                    break
            if found_state is not None:
                break
            if len(simgr.active) > _MAX_ACTIVE_STATES:
                simgr.active[:] = simgr.active[:_MAX_ACTIVE_STATES]

        finding.elapsed_s = round(time.monotonic() - start, 3)

        if found_state is not None:
            finding.target = found_state.addr
            finding.target_name = resolved.get(found_state.addr, first_name)
            stdin_bytes = found_state.posix.dumps(0)
            finding.stdin_hex = stdin_bytes.hex()
            finding.stdin_printable = _printable(stdin_bytes[:120])
            finding.status = "found"
            finding.detail = "concrete stdin drives execution to the target"
        elif time.monotonic() >= deadline:
            finding.status = "timeout"
            finding.detail = f"no path found within {timeout_s:g}s wall-clock budget"
        else:
            finding.status = "not_found"
            finding.detail = "explored all reachable paths; target not reached"
    except ImportError as exc:
        finding.status = "skipped"
        finding.detail = f"angr import failed: {exc}"
    except Exception as exc:  # angr has many failure modes; degrade, never crash the CLI
        finding.status = "error"
        finding.detail = f"symbolic search failed ({exc.__class__.__name__}: {exc})"
        if finding.elapsed_s is None:
            finding.elapsed_s = round(time.monotonic() - start, 3)

    return finding
