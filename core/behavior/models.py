"""Data model for the plain-language runtime trace (``binexplain trace``).

Pure data only — NO UI, NO I/O. Every field is a JSON-clean primitive, ``None`` or a
list of dataclasses, so ``dataclasses.asdict(report)`` serializes straight to JSON (mirrors
every other phase's model).

Facts vs hypotheses (CLAUDE.md principle 3): what the binary *actually did* when we ran it —
the syscalls it issued, the library functions it called, the arguments it passed — are
**facts** (we observed them). The plain-language label we attach ("looks like a password
check") is an interpretation; it is worded as such, never asserted. The trace EXECUTES the
target (CLI-only; the web product never runs the binary), and every sentence is nailed to a
concrete call + argument (principle 2).
"""

from __future__ import annotations

from dataclasses import dataclass, field

SCHEMA_VERSION = 1

# Event categories, with the rank used to lead with what matters for CTF (principle 3,
# lower = more important). A flag-shaped file open and command execution top the list.
CATEGORY_PRIORITY: dict[str, int] = {
    "exec": 10,  # ran a command / spawned a shell
    "flag_file": 5,  # opened a file whose name looks like a flag/secret
    "compare": 20,  # compared input against a fixed string (password/key check)
    "env": 15,  # read an environment variable (often where a flag is planted)
    "network": 30,  # connected out / bound / listened
    "file": 40,  # opened some other (non-noise) file
    "input": 50,  # read input from stdin / a socket
    "output": 60,  # wrote output
    "other": 70,
}


@dataclass
class TraceEvent:
    """One observed call, already translated to plain language.

    ``tool`` is ``"strace"`` (a syscall) or ``"ltrace"`` (a library call). ``seq`` is the
    0-based order the call appeared in that tool's log. ``call`` is the raw syscall/function
    name; ``sentence`` is the layman translation; ``raw`` is the original trace line.
    ``highlight`` marks the lines that matter for exploitation (surfaced first, de-duplicated
    across tools via ``key``). ``noise`` marks loader/libc/locale housekeeping, hidden from
    the plain timeline and shown only under ``--raw``.
    """

    tool: str
    seq: int
    category: str
    priority: int
    call: str
    sentence: str
    raw: str
    key: str = ""  # dedup key for highlights (e.g. the filename / compared constant)
    highlight: bool = False
    noise: bool = False


@dataclass
class TracerRun:
    """What one tracer produced — all facts.

    ``available`` is whether the tool is on PATH; ``ran`` is whether we got to execute it;
    ``attached`` is whether it actually produced any library/syscall records (ltrace cannot
    attach to a static binary — ``attached`` is False and ``note`` says why). The run's
    exit/signal/timeout come straight from the shared sandbox.
    """

    tool: str
    available: bool = False
    ran: bool = False
    attached: bool = False
    event_count: int = 0
    exit_code: int | None = None
    signal_name: str | None = None
    timed_out: bool = False
    raw_lines: list[str] = field(default_factory=list)  # capped snapshot of the trace log
    raw_truncated: bool = False
    note: str | None = None  # why it was unavailable / could not attach / degraded


@dataclass
class TraceReport:
    """Top-level ``trace`` result. Always valid; gaps explained in ``notes``."""

    schema_version: int = SCHEMA_VERSION
    path: str = ""
    ran: bool = False  # did we execute the target under at least one tracer?
    strace: TracerRun | None = None
    ltrace: TracerRun | None = None
    highlights: list[TraceEvent] = field(default_factory=list)  # ranked, deduped, best first
    timeline: list[TraceEvent] = field(default_factory=list)  # merged, in program order
    summary: list[str] = field(default_factory=list)  # plain one-liners (the headline read)
    notes: list[str] = field(default_factory=list)  # degradation / honesty channel
