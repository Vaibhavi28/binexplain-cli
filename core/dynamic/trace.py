"""Crash tracing: run the target once under gdb and, if it faults, say where control died.

This turns "it segfaults" into evidence nailed to an address (CLAUDE.md principle 2): the
faulting instruction pointer, the address whose access faulted, a curated register set,
and — the key exploitability tell — whether the fault is a **control-flow hijack** (PC
itself points at the bad address, i.e. a return/`call` went somewhere unmapped) rather
than a mere bad data access. All of it is fact: it is what the binary actually did.
"""

from __future__ import annotations

import re

from .gdbrunner import run_gdb
from .models import CrashTrace
from .sandbox import SandboxLimits

# Registers we surface — small, curated (x86-64). A non-x86 target simply yields none.
_REG_NAMES = ("rsp", "rbp", "rax", "rbx", "rdi", "rsi", "rdx", "rcx")

_TRACE_COMMANDS = [
    "run < {STDIN}",
    'printf "BX_PC=%#lx\\n", $pc',
    'printf "BX_SIADDR=%#lx\\n", $_siginfo._sifields._sigfault.si_addr',
    'printf "BX_REGS '
    + " ".join(f"{r}=%#lx" for r in _REG_NAMES)
    + '\\n", '
    + ", ".join(f"${r}" for r in _REG_NAMES),
    "x/i $pc",
]

_SIGNAL_RE = re.compile(r"Program received signal (\w+)")
_PC_RE = re.compile(r"BX_PC=(0x[0-9a-fA-F]+)")
_SIADDR_RE = re.compile(r"BX_SIADDR=(0x[0-9a-fA-F]+)")
_REGS_RE = re.compile(r"BX_REGS (.+)")
_EXITED_RE = re.compile(r"\[Inferior .*exited (normally|with code)")
_DISASM_RE = re.compile(r"=>\s*0x[0-9a-fA-F]+[^:]*:\s*(.+)")


def _parse_int(text: str | None) -> int | None:
    if not text:
        return None
    try:
        return int(text, 16)
    except ValueError:
        return None


def _parse_regs(line: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for m in re.finditer(r"(\w+)=(0x[0-9a-fA-F]+)", line):
        val = _parse_int(m.group(2))
        if val is not None:
            out[m.group(1)] = val
    return out


def trace_crash(
    path: str,
    *,
    stdin_data: bytes = b"",
    timeout: float = 15.0,
    disable_aslr: bool = True,
    limits: SandboxLimits | None = None,
) -> CrashTrace | None:
    """Run ``path`` under gdb with ``stdin_data``; return a :class:`CrashTrace` if it
    faulted, else ``None`` (clean exit, or gdb unavailable)."""
    run = run_gdb(
        path,
        _TRACE_COMMANDS,
        stdin_data=stdin_data,
        timeout=timeout,
        disable_aslr=disable_aslr,
        limits=limits or SandboxLimits(),
    )
    if not run.ran:
        return None

    out = run.output
    sig = _SIGNAL_RE.search(out)
    if sig is None:
        # No fatal signal reported -> clean exit (or timeout with no fault).
        return None

    fault_pc = _parse_int(_PC_RE.search(out).group(1)) if _PC_RE.search(out) else None
    fault_addr = _parse_int(_SIADDR_RE.search(out).group(1)) if _SIADDR_RE.search(out) else None
    regs_m = _REGS_RE.search(out)
    registers = _parse_regs(regs_m.group(1)) if regs_m else {}
    disasm_m = _DISASM_RE.search(out)
    disasm = disasm_m.group(1).strip() if disasm_m else None

    # Control-flow hijack: the instruction pointer itself is the faulting address, i.e.
    # execution was redirected to unmapped memory (ret/call into attacker-shaped bytes),
    # as opposed to a bad read/write where si_addr is a data pointer distinct from PC.
    control_hijack = fault_pc is not None and fault_addr is not None and fault_pc == fault_addr

    return CrashTrace(
        signal_name=sig.group(1),
        fault_pc=fault_pc,
        fault_addr=fault_addr,
        control_hijack=control_hijack,
        registers=registers,
        disasm_at_pc=disasm,
    )
