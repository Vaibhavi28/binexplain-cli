"""Heap-analysis data model (Phase 3, assist-only).

Pure data, JSON-clean (``dataclasses.asdict`` serializes straight to JSON), mirroring the
other core phases. The CLAUDE.md contract is encoded in the shapes:

* heap exploitation CANNOT be reliably auto-solved from static code — the output is a set
  of **hypotheses** (suspicious sites), each with a confidence TIER and concrete evidence
  (an address + the malloc/free pattern), never an auto-solve claim (principles 4 / 6);
* each bug names the **primitive** it yields and the likely **house-of** technique, sourced
  from a declarative allocator model (``allocator.py``), with an honest hardening note when
  modern glibc blocks the naive version (like ``ret2dlresolve`` on this host);
* the report is **total**: even with no bug found it returns a valid report with an honest
  "nothing conclusive, here is how to drive it by hand" note (never-fail floor).
"""

from __future__ import annotations

from dataclasses import dataclass, field

SCHEMA_VERSION = 1

# Stable bug-class keys. These are the vocabulary the allocator model is keyed on.
BUG_USE_AFTER_FREE = "use_after_free"
BUG_DOUBLE_FREE = "double_free"
BUG_HEAP_OVERFLOW = "heap_overflow"
BUG_DANGLING_POINTER = "dangling_pointer"

BUG_CLASSES = (
    BUG_USE_AFTER_FREE,
    BUG_DOUBLE_FREE,
    BUG_HEAP_OVERFLOW,
    BUG_DANGLING_POINTER,
)


@dataclass
class HeapCallSite:
    """One concrete heap-allocator call (fact): malloc/calloc/realloc/free and friends."""

    func: str  # allocator function, e.g. "malloc" / "free"
    call_vaddr: int | None  # address of the call instruction
    func_name: str | None  # enclosing function, e.g. "sym.use_after_free"
    slot: str | None = None  # the stack/pointer slot the result or arg touches, e.g. "var_10h"
    size: int | None = None  # allocation size when a constant was visible


@dataclass
class HeapBug:
    """A single suspicious heap site — a hypothesis, not a fact.

    ``primitive`` / ``technique`` / ``hardening`` are filled from the allocator model
    (``allocator.py``); ``explanation`` / ``exploit_path`` are the plain-language payload.
    """

    bug_class: str  # one of BUG_CLASSES
    title: str  # display title, e.g. "Double free"
    confidence: str = "low"  # "high" | "medium" | "low" (never "fact" — heap is a hypothesis)
    func_name: str | None = None  # enclosing function
    vaddr: int | None = None  # the site that makes it a bug (the 2nd free, the UAF use, …)
    slot: str | None = None  # the heap pointer involved
    pattern: str = ""  # the malloc/free pattern in one line (evidence, with addresses)
    evidence: list[str] = field(default_factory=list)  # the exact call chain, each with addr
    # --- allocator model (what the bug BUYS you) ---
    primitive: str = ""  # e.g. "arbitrary allocation (return attacker-chosen pointer)"
    technique: str = ""  # likely house-of, e.g. "tcache poisoning"
    hardening: str | None = None  # honest note when modern glibc blocks the naive version
    # --- plain-language payload (principle 2/3) ---
    explanation: str = ""  # what it is + why it's exploitable, in everyday words
    exploit_path: list[str] = field(default_factory=list)  # the human exploit steps
    unknowns: list[str] = field(default_factory=list)  # what static analysis cannot decide


@dataclass
class HeapDynamic:
    """Optional runtime corroboration: glibc's own heap-corruption detector firing.

    glibc aborts with a named message ("free(): double free detected in tcache 2",
    "malloc(): corrupted top size", …) when it catches heap misuse. Observing one is a
    strong, honest confirmation that a heap bug is really reachable — and, on a hardened
    host, direct evidence of the mitigation that blocks the naive technique (principle 4).
    """

    ran: bool = False
    glibc_error: str | None = None  # the exact glibc abort line, if one fired
    signal: int | None = None  # terminating signal (e.g. 6 = SIGABRT)
    confirms: str | None = None  # the bug_class this run corroborates, if any
    note: str = ""


@dataclass
class HeapReport:
    """Top-level heap analysis result. Always valid (never-fail floor)."""

    schema_version: int = SCHEMA_VERSION
    ok: bool = True
    assist_only: bool = True  # heap is NEVER auto-solved — this flag is load-bearing
    engine: str = ""
    analyzed: bool = False  # True when a backend could disassemble; False => facts only
    glibc_version: str | None = None  # the host libc, for honest hardening notes
    call_sites: list[HeapCallSite] = field(default_factory=list)
    bugs: list[HeapBug] = field(default_factory=list)  # ranked, best confidence first
    dynamic: HeapDynamic | None = None
    notes: list[str] = field(default_factory=list)  # degradation / honest-floor channel
