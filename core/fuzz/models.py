"""Phase (fuzzing) data model — pure data, JSON-clean, no UI, no I/O.

Mirrors the other phases: ``dataclasses.asdict(report)`` serializes straight to JSON;
addresses are ``int`` (hex is a rendering concern). Facts vs hypotheses (CLAUDE.md
principle 3) are kept distinct here too: *that* an input crashed the target and *which
signal* it raised are facts (we ran it); whether the crash is **exploitable** is a graded
hypothesis — control of the instruction pointer is strong evidence, a bad data read is
weak — so every crash carries both the facts and an honest exploitability verdict with the
reasons behind it.
"""

from __future__ import annotations

from dataclasses import dataclass, field

SCHEMA_VERSION = 1

# Exploitability tiers for a discovered crash, strongest first.
EXPLOITABLE = "likely"  # we control the instruction pointer (classic RIP hijack)
MAYBE = "maybe"  # a write to an attacker-shaped address, or a suggestive fault
UNLIKELY = "unlikely"  # a read fault / mitigation-triggered abort; no obvious primitive


@dataclass
class FuzzCapabilities:
    """What fuzzing this host can actually do — probed, never assumed."""

    afl_present: bool = False
    afl_detail: str | None = None
    mode: str = "none"  # the mode that WILL be used on this target: qemu|instrumented|blackbox|none
    mode_detail: str | None = None
    qemu_mode: bool = False  # afl-qemu-trace available (source-less coverage)
    coverage: bool = False  # the chosen mode gives edge coverage (guided search)
    crash_detection_reliable: bool = True  # False behind an apport/systemd core_pattern pipe
    crash_detection_detail: str | None = None


@dataclass
class Crash:
    """One unique crash, with the facts of what happened and a graded exploitability call.

    ``input_hex`` is the exact crashing input (hex so arbitrary bytes round-trip through
    JSON); ``input_path`` is a durable copy on disk. The triage facts come from re-running
    the input under the shared crash tracer: ``fault_pc`` / ``fault_addr`` / the register
    snapshot, and ``control_hijack`` — the instruction pointer IS the faulting address,
    i.e. a return/call landed on attacker-shaped bytes. ``crash_site`` is the dedup key.
    """

    input_hex: str = ""
    input_len: int = 0
    input_path: str | None = None
    input_printable: str | None = None  # best-effort preview of the crashing bytes
    signal: int | None = None
    signal_name: str | None = None
    fault_pc: int | None = None
    fault_addr: int | None = None
    control_hijack: bool = False  # RIP control — PC itself points at the bad address
    rip_control: bool = False  # same fact, named for the exploit chain's vocabulary
    write_primitive: bool = False  # the faulting instruction was a write we may steer
    crash_site: str | None = None  # dedup key (normalized fault location)
    disasm_at_pc: str | None = None
    registers: dict[str, int] = field(default_factory=dict)
    exploitability: str = UNLIKELY
    reasons: list[str] = field(default_factory=list)
    triaged: bool = False  # did the crash tracer run on it (gdb available)?


@dataclass
class FuzzReport:
    """Top-level fuzzing result. Always valid; gaps and blockers explained in ``notes``."""

    schema_version: int = SCHEMA_VERSION
    path: str = ""
    ran: bool = False  # did a campaign actually execute?
    capabilities: FuzzCapabilities = field(default_factory=FuzzCapabilities)
    budget_s: float = 0.0
    elapsed_s: float = 0.0
    execs: int | None = None
    crashes_found: int = 0  # total crashing inputs AFL saved (before dedup)
    unique_crashes: int = 0  # after dedup by crash site
    crashes: list[Crash] = field(default_factory=list)  # unique, most-exploitable first
    next_step: str = ""  # honest, human-readable path forward
    blocker: str | None = None  # why nothing ran / nothing was found, when applicable
    notes: list[str] = field(default_factory=list)

    @property
    def found_exploitable(self) -> bool:
        return any(c.exploitability == EXPLOITABLE for c in self.crashes)

    @property
    def best_crash(self) -> Crash | None:
        return self.crashes[0] if self.crashes else None
