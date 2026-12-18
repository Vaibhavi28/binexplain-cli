"""Crash triage: turn a crashing input into evidence and an honest exploitability call.

For each crash we re-run the input under the shared crash tracer (``core.dynamic.trace``)
— the same engine the offset-finder stands on — so triage facts are nailed to concrete
addresses (CLAUDE.md principle 2): the faulting instruction pointer, the address whose
access faulted, a curated register snapshot, and the key tell — did the instruction
pointer itself land on attacker-shaped bytes (a control-flow hijack / RIP control).

The exploitability verdict is a graded HYPOTHESIS (principle 3), strongest first:

* **likely** — RIP control: the program counter is the faulting address. One mutation
  reached a return/call into bytes we supplied. This is the one that chains to autopwn.
* **maybe** — a write fault to an address that looks input-controlled (a write primitive
  we may be able to steer), or a read fault through an input-shaped pointer.
* **unlikely** — a read fault with no input influence, or a SIGABRT (a mitigation such as
  stack-smashing detection or _FORTIFY fired: the bug exists but is guarded here).

Dedup is by crash SITE, so a hundred mutations of one bug collapse to one finding.
"""

from __future__ import annotations

from core.dynamic.sandbox import SandboxLimits
from core.dynamic.trace import trace_crash

from .models import EXPLOITABLE, MAYBE, UNLIKELY, Crash

_SIGABRT = 6
_SIGSEGV = 11
_SIGNAMES = {4: "SIGILL", 6: "SIGABRT", 7: "SIGBUS", 8: "SIGFPE", 11: "SIGSEGV", 31: "SIGSYS"}

# Mnemonics whose destination operand is memory (a store) — a faulting one is a candidate
# write primitive. We only need the leading token of the tracer's disassembly text.
_WRITE_MNEMONICS = ("mov", "stos", "movs", "push", "rep")


def _signal_name(sig: int | None) -> str | None:
    if sig is None:
        return None
    return _SIGNAMES.get(sig, f"SIG{sig}")


def _printable(data: bytes, limit: int = 60) -> str:
    chunk = data[:limit]
    text = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in chunk)
    return text + ("…" if len(data) > limit else "")


def _looks_input_controlled(addr: int | None) -> bool:
    """Heuristic: do the low bytes of ``addr`` look like ASCII input (e.g. 0x4141414141)?

    A faulting address built mostly from printable bytes strongly suggests our input bytes
    flowed into the pointer — raising the crash from "random bad read" to "maybe steerable".
    """
    if not addr:
        return False
    nonzero = [b for b in addr.to_bytes(8, "little") if b != 0]
    if not nonzero:
        return False
    printable = sum(1 for b in nonzero if 0x20 <= b <= 0x7E)
    return printable >= max(2, len(nonzero) - 1)


def _is_write(disasm: str | None) -> bool:
    if not disasm:
        return False
    mnem = disasm.strip().split(None, 1)[0].lower()
    # a store looks like "mov DWORD PTR [rax], ..." — destination is a memory operand
    if mnem in _WRITE_MNEMONICS and "[" in disasm and "]," in disasm.replace(" ", ""):
        return True
    return mnem in ("stosb", "stosd", "stosq", "movsb", "movsq")


def triage_crash(
    path: str,
    data: bytes,
    *,
    afl_signal: int | None = None,
    timeout: float = 12.0,
) -> Crash:
    """Triage one crashing input: run it under the tracer and grade exploitability.

    Never raises: if the tracer is unavailable (no gdb) the crash still comes back with the
    facts we have (the signal AFL recorded) and ``triaged=False``.
    """
    crash = Crash(
        input_hex=data.hex(),
        input_len=len(data),
        input_printable=_printable(data),
        signal=afl_signal,
        signal_name=_signal_name(afl_signal),
    )

    ct = None
    try:
        ct = trace_crash(
            path,
            stdin_data=data,
            timeout=timeout,
            disable_aslr=True,
            limits=SandboxLimits(wall_timeout_s=min(timeout, 10)),
        )
    except Exception:
        ct = None

    if ct is None:
        # No tracer (or it saw a clean exit this time). Fall back to AFL's recorded signal.
        crash.reasons.append(
            "not traced (gdb unavailable or non-deterministic crash); "
            "exploitability from signal only"
        )
        crash.crash_site = crash.signal_name or "unknown"
        crash.exploitability = _grade_from_signal(afl_signal)
        _note_signal(crash, afl_signal)
        return crash

    crash.triaged = True
    crash.signal_name = ct.signal_name or crash.signal_name
    crash.fault_pc = ct.fault_pc
    crash.fault_addr = ct.fault_addr
    crash.control_hijack = ct.control_hijack
    crash.disasm_at_pc = ct.disasm_at_pc
    crash.registers = dict(ct.registers)

    if ct.control_hijack:
        crash.rip_control = True
        crash.exploitability = EXPLOITABLE
        crash.crash_site = "ip-hijack"
        crash.reasons.append(
            f"instruction pointer under control: PC = faulting address {hex(ct.fault_pc)} "
            "(a return/call reached bytes from the input)"
        )
        return crash

    name = (ct.signal_name or "").upper()
    # A SIGABRT means a mitigation fired (canary / _FORTIFY / assert) — check it BEFORE the
    # stack-smash tell below, since a tripped canary also leaves input bytes on the frame.
    if name == "SIGABRT" or afl_signal == _SIGABRT:
        crash.crash_site = hex(ct.fault_pc) if ct.fault_pc is not None else "SIGABRT"
        crash.exploitability = UNLIKELY
        crash.reasons.append(
            "SIGABRT — a mitigation fired (stack-smashing detector / _FORTIFY / assert): "
            "the bug is real but guarded in this build"
        )
        return crash

    # The common non-canonical stack smash: the CPU faults at/near the function epilogue
    # (a `ret`/`leave`) because the saved frame pointer was overwritten with our bytes. A
    # fully input-shaped saved rbp means the adjacent saved return address is ours too —
    # i.e. we control RIP — which is exactly the signal the offset-finder stands on. This
    # catches the overwhelmingly common case where the smashed return value is a plain
    # ASCII pattern (non-canonical), so PC never equals the faulting address.
    rbp = ct.registers.get("rbp")
    epilogue = (ct.disasm_at_pc or "").strip().lower().startswith(("ret", "leave"))
    if _looks_input_controlled(rbp) and (epilogue or ct.fault_addr in (0, None)):
        crash.rip_control = True
        crash.exploitability = EXPLOITABLE
        crash.crash_site = "stack-smash"
        crash.reasons.append(
            f"saved frame pointer rbp = {hex(rbp)} is input-controlled at the epilogue "
            "(`" + (ct.disasm_at_pc or "ret") + "`) — the saved return address is "
            "overwritable: RIP control via a stack smash (offset measurable)"
        )
        return crash

    site = hex(ct.fault_pc) if ct.fault_pc is not None else (ct.signal_name or "unknown")
    crash.crash_site = site

    wrote = _is_write(ct.disasm_at_pc)
    controlled = _looks_input_controlled(ct.fault_addr)
    if wrote and controlled:
        crash.write_primitive = True
        crash.exploitability = MAYBE
        crash.reasons.append(
            f"write fault at input-shaped address {hex(ct.fault_addr)} "
            f"(`{ct.disasm_at_pc}`) — a possible write primitive"
        )
    elif wrote:
        crash.write_primitive = True
        crash.exploitability = MAYBE
        crash.reasons.append(f"write fault (`{ct.disasm_at_pc}`) at {hex(ct.fault_addr or 0)}")
    elif controlled:
        crash.exploitability = MAYBE
        crash.reasons.append(
            f"read fault through an input-shaped pointer {hex(ct.fault_addr or 0)} "
            "— input reaches a dereference"
        )
    else:
        crash.exploitability = UNLIKELY
        crash.reasons.append(
            f"{ct.signal_name or 'fault'} at PC {hex(ct.fault_pc or 0)}, "
            f"accessing {hex(ct.fault_addr or 0)} — no obvious input control"
        )
    return crash


def _grade_from_signal(sig: int | None) -> str:
    if sig == _SIGSEGV:
        return MAYBE  # a segfault is suggestive but unconfirmed without a trace
    return UNLIKELY


def _note_signal(crash: Crash, sig: int | None) -> None:
    if sig is not None and crash.signal_name:
        crash.reasons.insert(0, f"AFL recorded {crash.signal_name}")


def dedup(crashes: list[Crash]) -> list[Crash]:
    """Collapse crashes that share a crash site, keeping the most-exploitable exemplar.

    Ordered most-exploitable first so the headline and the exploit chain see the best
    crash immediately (principle 4: surface what actually matters).
    """
    rank = {EXPLOITABLE: 0, MAYBE: 1, UNLIKELY: 2}
    best: dict[str, Crash] = {}
    for c in crashes:
        key = c.crash_site or c.input_hex
        cur = best.get(key)
        if cur is None or rank[c.exploitability] < rank[cur.exploitability]:
            best[key] = c
    return sorted(best.values(), key=lambda c: (rank[c.exploitability], c.input_len))
