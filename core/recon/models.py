"""Phase 0 recon data model.

Pure data only — NO UI, NO I/O. Every field is a JSON-clean primitive, ``None``,
or a list of dataclasses, so ``dataclasses.asdict(report)`` serializes straight to
JSON. Addresses are stored as ``int`` (hex is a rendering concern); rendering lives
in ``cli/render.py``.

Facts vs hypotheses (CLAUDE.md principle 3): Phase 0 is fact-only. The ``Confidence``
enum is defined here now so Phase 1 archetype detectors reuse the same vocabulary.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum

SCHEMA_VERSION = 1


class Confidence(StrEnum):
    """Shared confidence vocabulary (CLAUDE.md principle 3).

    ``FACT`` is for deterministic signals (NX disabled, win() at 0x…). The other
    tiers grade *hypotheses* — which exploit archetype applies — because static code
    underdetermines runtime. ``StrEnum`` => ``asdict`` emits the value.
    """

    FACT = "fact"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def rank(self) -> int:
        """Ordering for ranking hypotheses (higher = stronger)."""
        return {"fact": 4, "high": 3, "medium": 2, "low": 1}[self.value]


@dataclass
class FileFacts:
    """Deterministic file identity. All facts."""

    path: str
    size: int | None = None
    format: str | None = None  # core.format, e.g. "elf64"
    bintype: str | None = None  # bin.bintype, e.g. "elf"; None => unrecognized
    arch: str | None = None  # "x86"
    bits: int | None = None  # 64
    endian: str | None = None  # "little" | "big"
    os: str | None = None  # "linux"
    binclass: str | None = None  # "ELF64"
    linking: str | None = None  # "static" | "dynamic"
    pie: bool | None = None
    stripped: bool | None = None
    lang: str | None = None
    interp: str | None = None  # dynamic loader path


@dataclass
class Protections:
    """checksec-style mitigations. All facts, each tied to how it was derived."""

    nx: bool | None = None
    pie: bool | None = None
    relro: str | None = None  # "full" | "partial" | "none"
    canary: bool | None = None
    fortify: bool | None = None
    rpath: str | None = None
    canary_evidence: str | None = None
    fortify_evidence: str | None = None


@dataclass
class Import:
    name: str
    plt: int | None = None  # address of the PLT stub (call target) — evidence
    type: str | None = None  # "FUNC"
    bind: str | None = None  # "GLOBAL"
    category: str | None = None  # "overflow"|"format"|"exec"|"memperm"|"io"|None
    note: str | None = None  # why it is interesting


@dataclass
class Symbol:
    name: str
    vaddr: int | None = None
    type: str | None = None  # "FUNC" | "OBJ" | ...
    size: int | None = None
    bind: str | None = None
    is_imported: bool = False


@dataclass
class Section:
    name: str
    vaddr: int | None = None
    vsize: int | None = None
    size: int | None = None
    perm: str | None = None  # "-r-x"
    writable_exec: bool = False  # RWX smell


@dataclass
class InterestingString:
    value: str
    vaddr: int | None = None
    paddr: int | None = None
    section: str | None = None
    category: str = ""  # "shell"|"format"|"flag"|"path"|"libc"


@dataclass
class Gadget:
    vaddr: int | None
    insns: str  # "pop rdi ; ret"
    kind: str  # curated key, e.g. "pop_rdi"


@dataclass
class DisasmLine:
    """One disassembled instruction in a call-site window."""

    vaddr: int | None
    text: str  # "call sym.imp.gets"
    is_reader_call: bool = False  # True on the input-reading call itself


@dataclass
class ReaderCallSite:
    """A concrete site where the program reads attacker-controlled input.

    This is the evidence-specificity payload (CLAUDE.md principle 2): not "may read
    unsafely" but "call to gets at 0x4011f8 inside sym.vuln", with the surrounding
    disassembly so the buffer/offset is visible.
    """

    reader: str  # import name, e.g. "gets" / "__isoc99_scanf"
    category: str | None  # the import category, e.g. "overflow"
    call_vaddr: int | None  # address of the call instruction
    func_name: str | None  # enclosing function, e.g. "sym.vuln"
    func_vaddr: int | None  # its entry address
    disasm: list[DisasmLine] = field(default_factory=list)  # window around the call


@dataclass
class ReconReport:
    """Top-level result. Always valid, even on garbage input (see ``notes``)."""

    schema_version: int = SCHEMA_VERSION
    ok: bool = True  # False only on a catastrophic (unreadable) input
    engine: str = ""  # "rzpipe" | "rz-bin" | "none"
    file: FileFacts | None = None
    protections: Protections | None = None
    imports: list[Import] = field(default_factory=list)
    dangerous_imports: list[Import] = field(default_factory=list)  # convenience subset
    symbols: list[Symbol] = field(default_factory=list)
    win_candidates: list[Symbol] = field(default_factory=list)
    sections: list[Section] = field(default_factory=list)
    strings: list[InterestingString] = field(default_factory=list)
    encoded_strings: list = field(default_factory=list)  # EncodedFinding (core.decode)
    gadgets: list[Gadget] = field(default_factory=list)
    gadgets_searched: bool = False  # distinguishes "ran, none found" from "not run"
    reader_call_sites: list[ReaderCallSite] = field(default_factory=list)
    disasm_searched: bool = False  # distinguishes "ran, none found" from "not run"
    notes: list[str] = field(default_factory=list)  # degradation / partial-fact channel
