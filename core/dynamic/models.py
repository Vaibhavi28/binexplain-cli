"""Phase 3 dynamic-analysis data model.

Pure data only — NO UI, NO I/O. Every field is a JSON-clean primitive, ``None``, or a
list of dataclasses, so ``dataclasses.asdict(report)`` serializes straight to JSON
(mirrors the Phase 0/1 models). Addresses are stored as ``int``; hex is a rendering
concern handled in ``cli/render.py``.

Facts vs hypotheses (CLAUDE.md principle 3): what the binary *actually did* when we ran
it — the exit signal, the bytes it printed, whether it crashed — are **facts**. Whether
a function "leaks the flag" or an input "reaches" a target is a **hypothesis** graded by
the shared :class:`~core.recon.models.Confidence` tiers. Dynamic analysis *executes* the
target (CLI-only; the web product never does), so every observation is nailed to a
concrete signal/address/output (principle 2).
"""

from __future__ import annotations

from dataclasses import dataclass, field

SCHEMA_VERSION = 1


@dataclass
class DynamicCapabilities:
    """What the host can actually do — probed, not assumed.

    Phase 3 degrades per capability: no gdb => no redirect probing; no angr => no
    symbolic leak-finder; no ``setarch`` => runs are ASLR-on and addresses vary. Each
    ``*_detail`` carries the one-line reason so the report explains a gap instead of
    silently skipping (CLAUDE.md: honesty over flash).
    """

    gdb: bool = False
    gdb_detail: str | None = None
    ptrace: bool = False
    ptrace_detail: str | None = None
    aslr_off: bool = False
    aslr_off_detail: str | None = None
    angr: bool = False
    angr_detail: str | None = None

    @property
    def can_probe(self) -> bool:
        """Win-function redirect probing needs gdb driving its own child (ptrace)."""
        return self.gdb and self.ptrace


@dataclass
class RunOutcome:
    """One sandboxed execution of the target — all facts.

    ``signal`` is the terminating signal number (``None`` if it exited normally);
    ``crashed`` is True for a fault-class signal (SIGSEGV/SIGBUS/SIGILL/SIGABRT/SIGFPE).
    ``stdout``/``stderr`` are decoded, truncated snapshots; ``*_truncated`` flags say so.
    """

    argv: list[str] = field(default_factory=list)
    stdin_len: int = 0
    exit_code: int | None = None  # None when killed by a signal
    signal: int | None = None  # terminating signal number, else None
    signal_name: str | None = None  # e.g. "SIGSEGV"
    crashed: bool = False  # signal is in the fault class
    timed_out: bool = False  # killed by our wall-clock guard
    aslr_off: bool = False  # ran under setarch -R / personality(ADDR_NO_RANDOMIZE)
    duration_s: float | None = None
    stdout: str = ""
    stdout_truncated: bool = False
    stderr: str = ""
    stderr_truncated: bool = False


@dataclass
class CrashTrace:
    """gdb-observed crash detail — facts about where control died.

    Present only when a run faulted under gdb. ``control_hijack`` is True when the
    faulting instruction pointer is itself the bad/attacker-shaped address (PC points
    at unmapped memory), i.e. a classic control-flow hijack rather than a bad data
    access — a strong, address-specific exploitability signal.
    """

    signal_name: str | None = None
    fault_pc: int | None = None  # instruction pointer at the fault
    fault_addr: int | None = None  # address whose access faulted (si_addr), if known
    control_hijack: bool = False
    registers: dict[str, int] = field(default_factory=dict)  # small, curated set
    disasm_at_pc: str | None = None  # instruction text at fault_pc, if mapped


@dataclass
class WinProbe:
    """Result of redirecting execution into one candidate function and watching it.

    The headline Phase-3 primitive: for each real function entry we (a) score how likely
    calling it is to *leak* something (name + referenced strings), then (b) actually jump
    there under gdb and capture what it printed. ``captured`` is the exact stdout the
    redirect produced — the evidence. ``prints_flag`` is True when that output matches a
    flag shape (``flag{...}``, ``CTF{...}``, …): a near-certain win. The *score* is a
    hypothesis; ``captured`` and ``crashed`` are facts.
    """

    name: str
    vaddr: int | None = None
    leak_score: float = 0.0  # ranking heuristic — higher = more likely to leak
    leak_reasons: list[str] = field(default_factory=list)  # why it scored
    probed: bool = False  # did we actually redirect into it?
    crashed: bool = False  # the redirect faulted
    signal_name: str | None = None
    captured: str = ""  # stdout produced by the redirect (truncated)
    captured_truncated: bool = False
    prints_flag: bool = False  # captured output matched a flag shape
    note: str | None = None  # why it was not probed, etc.


@dataclass
class LeakFinding:
    """Symbolic (angr) leak/reachability search result.

    ``status`` is one of ``found`` | ``not_found`` | ``timeout`` | ``skipped`` |
    ``error`` — the search is a hypothesis engine behind a hard timeout, so the status is
    always explicit (principle 4). On ``found``, ``stdin_hex`` is a concrete input that
    drives execution to ``target`` (hex so arbitrary bytes round-trip through JSON).
    """

    status: str = "skipped"
    target: int | None = None  # address the search aimed to reach
    target_name: str | None = None
    stdin_hex: str | None = None  # concrete reaching input, hex-encoded
    stdin_printable: str | None = None  # best-effort printable preview
    elapsed_s: float | None = None
    timeout_s: float | None = None
    detail: str | None = None  # human explanation of the status


@dataclass
class DynamicReport:
    """Top-level Phase 3 result. Always valid; gaps explained in ``notes``."""

    schema_version: int = SCHEMA_VERSION
    path: str = ""
    ran: bool = False  # did we execute the target at all?
    capabilities: DynamicCapabilities = field(default_factory=DynamicCapabilities)
    baseline: RunOutcome | None = None  # a plain sandboxed run (facts)
    crash: CrashTrace | None = None  # populated if the baseline/trace faulted
    win_probes: list[WinProbe] = field(default_factory=list)  # ranked, best first
    leak: LeakFinding | None = None  # symbolic search (opt-in)
    notes: list[str] = field(default_factory=list)  # degradation / partial channel
