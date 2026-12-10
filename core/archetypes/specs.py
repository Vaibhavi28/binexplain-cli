"""Declarative archetype detectors.

Each :class:`ArchetypeSpec` is DATA, not code: it names the signals (from
``signals.py``) that define a path and how they combine. Built-in and user-added
detectors share this one format — ``ArchetypeSpec.from_dict`` loads the identical shape
from a plain dict (e.g. a user's JSON), satisfying CLAUDE.md principle 1 (preloaded +
user-added, SAME format). The classifier in ``classify.py`` interprets these; adding an
archetype means adding a spec, not writing a detector.

Fields:
* ``required``   — every one of these signals MUST fire or the archetype is not emitted.
* ``supporting`` — raise the score/confidence when present (never required).
* ``negating``   — if any fires, the archetype is suppressed (wrong preconditions).
* ``base_conf``  — the confidence ceiling when the required signals fire.
* ``promote_if`` — if ALL of these (⊆ supporting) also fire, bump one tier up.
* ``unknowns``   — what static analysis cannot decide for this path (shown verbatim).
"""

from __future__ import annotations

from dataclasses import dataclass

from core.recon.models import Confidence


@dataclass(frozen=True)
class ArchetypeSpec:
    name: str
    title: str
    summary: str
    required: tuple[str, ...]
    base_conf: Confidence
    supporting: tuple[str, ...] = ()
    negating: tuple[str, ...] = ()
    promote_if: tuple[str, ...] = ()
    unknowns: tuple[str, ...] = ()
    # Tiebreaker among candidates at the SAME confidence tier: higher wins. Encodes
    # "prefer the simplest/most-specific applicable exploit" (e.g. ret2win over
    # ret2shellcode when a win() exists). Never crosses tiers — confidence leads.
    priority: int = 50

    @classmethod
    def from_dict(cls, d: dict) -> ArchetypeSpec:
        """Load a detector from the same declarative shape a user would write."""
        return cls(
            name=d["name"],
            title=d.get("title", d["name"]),
            summary=d.get("summary", ""),
            required=tuple(d.get("required", ())),
            base_conf=Confidence(d.get("base_conf", "low")),
            supporting=tuple(d.get("supporting", ())),
            negating=tuple(d.get("negating", ())),
            promote_if=tuple(d.get("promote_if", ())),
            unknowns=tuple(d.get("unknowns", ())),
            priority=int(d.get("priority", 50)),
        )


# The preloaded detector set. Ordered roughly by how decisively static facts pin them;
# the classifier ranks by confidence+score, not by this order.
BUILTIN_SPECS: list[ArchetypeSpec] = [
    ArchetypeSpec(
        name="ret2win",
        priority=100,
        title="ret2win",
        summary="overflow the saved return address straight into a built-in win()/flag function",
        required=("win_function", "overflow_vector"),
        base_conf=Confidence.HIGH,
        supporting=("canary_absent", "bin_sh_string", "exec_import"),
        unknowns=(
            "exact padding to saved RIP (buffer size vs saved-RIP offset)",
            "whether win() is reachable with the available stack control",
            "argument setup if win() takes parameters",
        ),
    ),
    ArchetypeSpec(
        name="ret2shellcode",
        priority=90,
        title="ret2shellcode",
        summary="inject shellcode into executable memory and redirect execution to it",
        required=("overflow_vector", "nx_disabled"),
        base_conf=Confidence.HIGH,
        supporting=("rwx_section", "canary_absent"),
        negating=("nx_enabled",),
        unknowns=(
            "address to jump to (stack leak, jmp rsp, or a fixed RWX buffer)",
            "shellcode length budget and bad-byte constraints",
        ),
    ),
    ArchetypeSpec(
        name="ret2libc",
        priority=70,
        title="ret2libc / ret2system",
        summary="return into libc (system('/bin/sh') or a one-gadget) via the dynamic linker",
        required=("overflow_vector", "dynamic_linking", "nx_enabled", "libc_callable"),
        base_conf=Confidence.MEDIUM,
        supporting=("exec_import", "bin_sh_string", "pop_rdi_gadget", "leak_primitive"),
        negating=("nx_disabled", "static_linking"),
        promote_if=("exec_import", "bin_sh_string"),
        unknowns=(
            "libc base under ASLR (needs a leak unless no-PIE + no-ASLR)",
            "exact libc version / function offsets",
            "padding to saved RIP",
        ),
    ),
    ArchetypeSpec(
        name="rop",
        priority=60,
        title="plain ROP",
        summary="chain gadgets to invoke execve/syscall without calling into libc by name",
        required=("overflow_vector", "nx_enabled", "syscall_gadget"),
        base_conf=Confidence.MEDIUM,
        supporting=("static_linking", "pop_rax_gadget", "pop_rdi_gadget"),
        # arg-setup gadgets (pop rdi/rsi/rdx) make a clean execve chain feasible —
        # that is what distinguishes plain ROP from the register-starved SROP case.
        promote_if=("pop_rdi_gadget",),
        negating=("nx_disabled",),
        unknowns=(
            "full chain layout and a writable scratch buffer for \"/bin/sh\"",
            "padding to saved RIP",
        ),
    ),
    ArchetypeSpec(
        name="format_string",
        priority=85,
        title="format-string (GOT overwrite)",
        summary="a printf-family call on attacker data leaks memory and overwrites a GOT entry",
        required=("format_import", "input_reader"),
        base_conf=Confidence.LOW,
        supporting=("got_writable", "leak_primitive"),
        promote_if=("got_writable",),
        negating=(),
        unknowns=(
            "whether the format argument is actually attacker-controlled (the crux)",
            "the format string's stack offset ($N)",
            "which GOT entry to overwrite and the target to redirect it to",
        ),
    ),
    ArchetypeSpec(
        name="ret2dlresolve",
        priority=40,
        title="ret2dlresolve",
        summary="forge dynamic-linker structures to resolve and call system without a leak",
        required=("overflow_vector", "dynamic_linking", "no_pie", "got_writable"),
        base_conf=Confidence.LOW,
        supporting=("nx_enabled", "static_linking"),
        negating=("full_relro", "exec_import"),
        unknowns=(
            "whether a leak is truly unavailable (if so, dlresolve is the fallback)",
            "writable region and the forged Elf_Rel/Elf_Sym layout",
        ),
    ),
    ArchetypeSpec(
        name="srop",
        # ranked above plain ROP (60) so that when arg-setup gadgets are ABSENT — the
        # register-starved case where ROP can't build execve — SROP wins the tie.
        priority=65,
        title="SROP",
        summary="overflow into a forged sigcontext and sigreturn to control every register",
        required=("overflow_vector", "syscall_gadget"),
        base_conf=Confidence.LOW,
        supporting=("static_linking", "pop_rax_gadget"),
        promote_if=("pop_rax_gadget",),
        unknowns=(
            "a way to set rax=15 (rt_sigreturn) — a pop rax or a syscall that returns 15",
            "a writable region for the sigreturn frame",
        ),
    ),
    ArchetypeSpec(
        name="canary_leak",
        priority=80,
        title="canary-leak-then-overflow",
        summary="a canary is present, so leak it first, then overflow past it to the saved RIP",
        required=("canary_present", "overflow_vector", "leak_primitive"),
        base_conf=Confidence.MEDIUM,
        supporting=("format_import", "win_function"),
        unknowns=(
            "whether the leak primitive actually discloses the canary value",
            "the canary's offset within the frame",
        ),
    ),
]
