"""Plain-language analyst-track data model (Feature 2).

Pure data, JSON-clean (``dataclasses.asdict`` → JSON), like every other phase. The
``explain`` command turns the decompiler/disassembly into a layman walkthrough: for each
significant function, *what it does* in plain English, *who calls it* in words, and the
dangerous calls / magic constants / format-string sinks it contains. Raw assembly is kept
off by default and only attached when the caller asks (``--asm``).

Everything here is derived from static disassembly, so a behaviour read ("reads input",
"compares a value") is a confident description of the code, while reachability ("only
reachable by hijacking control flow") is a static inference — labelled as such in the
rendered text, never oversold (CLAUDE.md principles 2-4).
"""

from __future__ import annotations

from dataclasses import dataclass, field

SCHEMA_VERSION = 1


@dataclass
class CallOut:
    """One notable call made by a function, already translated to plain English."""

    target: str  # callee name, e.g. "gets", "system", "printf"
    vaddr: int | None = None  # address of the call instruction
    kind: str = "other"  # reader | exec | format | file | copy | random | other
    note: str = ""  # layman explanation


@dataclass
class MagicConstant:
    """An immediate the code compares against — often the gate a challenge checks."""

    value: int
    vaddr: int | None = None
    context: str = ""  # the instruction text it came from


@dataclass
class CodeAnnotation:
    """A plain-language note tied to one line of decompiled pseudocode.

    ``line`` indexes into :attr:`FunctionExplanation.pseudocode`. ``is_bug`` marks the
    line where the vulnerability actually lives, so the renderer can point a beginner at
    the exact spot (CLAUDE.md principle 2 — evidence nailed to a location).
    """

    line: int  # 0-based index into the function's pseudocode lines
    note: str  # plain-English explanation of what this line does / why it matters
    kind: str = "note"  # bug | gate | reader | exec | copy | file | note
    is_bug: bool = False


@dataclass
class FunctionExplanation:
    """A single function, explained for a human."""

    name: str
    vaddr: int | None = None
    size: int | None = None
    headline: str = ""  # one-line plain-English gist
    details: list[str] = field(default_factory=list)  # plain-English bullet points
    callers: list[str] = field(default_factory=list)  # names of functions that call this
    reachable_only_by_hijack: bool = False  # no caller + looks like a win/target
    is_win_target: bool = False  # name/shape says "this is the prize"
    calls: list[CallOut] = field(default_factory=list)  # notable calls, plain-English
    dangerous: list[str] = field(default_factory=list)  # dangerous callee names
    fmt_sinks: list[int] = field(default_factory=list)  # addrs of format-string sinks
    magic_constants: list[MagicConstant] = field(default_factory=list)
    strings: list[str] = field(default_factory=list)  # string literals it references
    pseudocode: list[str] = field(default_factory=list)  # decompiled C-like lines (if a
    #                                                       decompiler backend is available)
    code_annotations: list[CodeAnnotation] = field(default_factory=list)  # notes tied to
    #                                                                       pseudocode lines
    asm: list[str] = field(default_factory=list)  # raw disasm lines (only when requested)


@dataclass
class ExplainReport:
    """Top-level plain-language report. Always valid; gaps explained in ``notes``."""

    schema_version: int = SCHEMA_VERSION
    path: str = ""
    engine: str = ""
    decompiler: str = ""  # backend that produced the pseudocode (e.g. "rz-ghidra (pdg)"),
    #                       or "" when none is installed and we fell back to a summary
    exploit_path: list[str] = field(default_factory=list)  # lead: the bug and how you'd
    #                                                         exploit it (hypothesis, ranked)
    overview: list[str] = field(default_factory=list)  # whole-binary plain-English summary
    functions: list[FunctionExplanation] = field(default_factory=list)
    encoded_strings: list = field(default_factory=list)  # EncodedFinding (core.decode)
    notes: list[str] = field(default_factory=list)  # degradation / partial channel
