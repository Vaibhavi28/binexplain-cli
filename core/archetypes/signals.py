"""Named signal registry — the shared vocabulary archetype specs are built from.

A *signal* is a deterministic predicate over a Phase 0 ``ReconReport`` that either
fires, returning an :class:`Evidence` (a fact with its address/value), or stays silent
(``None``). Signals are the atoms; ``specs.py`` composes them declaratively into
archetypes, and the same registry is what a user-added detector references — so
preloaded and custom detectors share one format (CLAUDE.md principle 1).

Every signal is a FACT. The hypothesis lives one level up, in how specs combine them.
"""

from __future__ import annotations

from collections.abc import Callable

from core.recon.models import ReconReport
from core.recon.tables import READER_IMPORTS

from .models import Evidence

SignalFn = Callable[[ReconReport], Evidence | None]
_REGISTRY: dict[str, SignalFn] = {}


def signal(key: str) -> Callable[[SignalFn], SignalFn]:
    def register(fn: SignalFn) -> SignalFn:
        if key in _REGISTRY:
            raise ValueError(f"duplicate signal key: {key}")
        _REGISTRY[key] = fn
        return fn

    return register


def registry() -> dict[str, SignalFn]:
    return dict(_REGISTRY)


def evaluate(report: ReconReport) -> dict[str, Evidence]:
    """Run every registered signal once; return {key: Evidence} for those that fire."""
    out: dict[str, Evidence] = {}
    for key, fn in _REGISTRY.items():
        ev = fn(report)
        if ev is not None:
            out[key] = ev
    return out


# --- small helpers -------------------------------------------------------------


def _imports_by_category(report: ReconReport, category: str) -> list:
    return [i for i in report.imports if i.category == category]


def _import_named(report: ReconReport, names: set[str]):
    for i in report.imports:
        if i.name in names:
            return i
    return None


def _gadget_of_kind(report: ReconReport, kind: str):
    for g in report.gadgets:
        if g.kind == kind:
            return g
    return None


# --- overflow / input vector ---------------------------------------------------


@signal("overflow_vector")
def _overflow_vector(report: ReconReport) -> Evidence | None:
    # A plausible memory-corruption primitive: any overflow-category import (gets,
    # scanf, read, fgets, strcpy, strcat, sprintf, memcpy, …). Prefer a disassembled
    # reader call site (exact address) when one exists.
    for site in report.reader_call_sites:
        if site.category == "overflow":
            return Evidence(
                "overflow_vector",
                f"{site.reader}() call at {_hex(site.call_vaddr)}"
                + (f" in {site.func_name}" if site.func_name else ""),
                addr=site.call_vaddr,
            )
    for imp in report.imports:
        if imp.category == "overflow":
            return Evidence(
                "overflow_vector",
                f"overflow-prone {imp.name}() (plt {_hex(imp.plt)})",
                addr=imp.plt,
                value=imp.name,
            )
    return None


@signal("input_reader")
def _input_reader(report: ReconReport) -> Evidence | None:
    for site in report.reader_call_sites:
        return Evidence(
            "input_reader",
            f"{site.reader}() call at {_hex(site.call_vaddr)}",
            addr=site.call_vaddr,
        )
    for imp in report.imports:
        if imp.name in READER_IMPORTS:
            return Evidence("input_reader", f"reads input via {imp.name}()", addr=imp.plt)
    return None


# --- ret2win ------------------------------------------------------------------


# Phase 0's win() heuristic also flags the *vulnerable* function (names like "vuln",
# "target") as a hint. For ret2win we want a function that HANDS you code exec / the
# flag, not the one that contains the bug — so exclude those hint names here.
_NON_WIN = ("vuln", "target")


@signal("win_function")
def _win_function(report: ReconReport) -> Evidence | None:
    for s in report.win_candidates:
        if any(tok in s.name.lower() for tok in _NON_WIN):
            continue
        return Evidence("win_function", f"{s.name}() at {_hex(s.vaddr)}", addr=s.vaddr)
    return None


# --- protections as exploit signals -------------------------------------------


@signal("nx_disabled")
def _nx_disabled(report: ReconReport) -> Evidence | None:
    if report.protections and report.protections.nx is False:
        return Evidence("nx_disabled", "NX disabled — stack/data is executable")
    return None


@signal("nx_enabled")
def _nx_enabled(report: ReconReport) -> Evidence | None:
    if report.protections and report.protections.nx is True:
        return Evidence("nx_enabled", "NX enabled — code reuse required (no shellcode)")
    return None


@signal("rwx_section")
def _rwx_section(report: ReconReport) -> Evidence | None:
    for sec in report.sections:
        if sec.writable_exec:
            return Evidence(
                "rwx_section", f"RWX section {sec.name} at {_hex(sec.vaddr)}", addr=sec.vaddr
            )
    return None


@signal("canary_present")
def _canary_present(report: ReconReport) -> Evidence | None:
    if report.protections and report.protections.canary is True:
        ev = report.protections.canary_evidence or "stack canary present"
        return Evidence("canary_present", f"stack canary present ({ev})")
    return None


@signal("canary_absent")
def _canary_absent(report: ReconReport) -> Evidence | None:
    if report.protections and report.protections.canary is False:
        return Evidence("canary_absent", "no stack canary — saved RIP reachable by overflow")
    return None


@signal("got_writable")
def _got_writable(report: ReconReport) -> Evidence | None:
    if report.protections and report.protections.relro in ("partial", "none"):
        return Evidence(
            "got_writable", f"{report.protections.relro} RELRO — GOT entries are writable"
        )
    return None


@signal("full_relro")
def _full_relro(report: ReconReport) -> Evidence | None:
    if report.protections and report.protections.relro == "full":
        return Evidence("full_relro", "full RELRO — GOT is read-only")
    return None


@signal("no_pie")
def _no_pie(report: ReconReport) -> Evidence | None:
    pie = report.file.pie if report.file else None
    if pie is False:
        return Evidence("no_pie", "no PIE — code/GOT at fixed addresses")
    return None


@signal("pie_enabled")
def _pie_enabled(report: ReconReport) -> Evidence | None:
    pie = report.file.pie if report.file else None
    if pie is True:
        return Evidence("pie_enabled", "PIE — addresses need a leak")
    return None


# --- linking ------------------------------------------------------------------


@signal("dynamic_linking")
def _dynamic(report: ReconReport) -> Evidence | None:
    if report.file and report.file.linking == "dynamic":
        return Evidence("dynamic_linking", "dynamically linked — libc available via PLT/GOT")
    return None


@signal("static_linking")
def _static(report: ReconReport) -> Evidence | None:
    if report.file and report.file.linking == "static":
        return Evidence("static_linking", "statically linked — no PLT/libc, self-contained ROP")
    return None


# --- useful imports -----------------------------------------------------------


@signal("exec_import")
def _exec_import(report: ReconReport) -> Evidence | None:
    execs = _imports_by_category(report, "exec")
    if execs:
        imp = execs[0]
        return Evidence("exec_import", f"{imp.name}() imported (plt {_hex(imp.plt)})", addr=imp.plt)
    return None


@signal("format_import")
def _format_import(report: ReconReport) -> Evidence | None:
    fmts = _imports_by_category(report, "format")
    if fmts:
        imp = fmts[0]
        return Evidence(
            "format_import", f"{imp.name}() imported (plt {_hex(imp.plt)})", addr=imp.plt
        )
    return None


@signal("leak_primitive")
def _leak_primitive(report: ReconReport) -> Evidence | None:
    imp = _import_named(
        report, {"puts", "printf", "write", "send", "fwrite", "perror", "putchar"}
    )
    if imp is not None:
        return Evidence(
            "leak_primitive",
            f"{imp.name}() can disclose memory (plt {_hex(imp.plt)})",
            addr=imp.plt,
        )
    return None


@signal("libc_callable")
def _libc_callable(report: ReconReport) -> Evidence | None:
    # ret2libc needs a way to actually reach a libc routine: either a useful function
    # is already imported (exec), or an output primitive exists to leak libc first.
    ev = _exec_import(report) or _leak_primitive(report)
    if ev is not None:
        return Evidence("libc_callable", f"libc reachable — {ev.detail}", addr=ev.addr)
    return None


@signal("bin_sh_string")
def _bin_sh(report: ReconReport) -> Evidence | None:
    for s in report.strings:
        if s.category == "shell" and "sh" in s.value:
            return Evidence("bin_sh_string", f'"{s.value}" at {_hex(s.vaddr)}', addr=s.vaddr)
    return None


# --- gadgets ------------------------------------------------------------------


@signal("pop_rdi_gadget")
def _pop_rdi(report: ReconReport) -> Evidence | None:
    g = _gadget_of_kind(report, "pop_rdi")
    if g:
        return Evidence("pop_rdi_gadget", f"pop rdi ; ret at {_hex(g.vaddr)}", addr=g.vaddr)
    return None


@signal("syscall_gadget")
def _syscall(report: ReconReport) -> Evidence | None:
    g = _gadget_of_kind(report, "syscall") or _gadget_of_kind(report, "int80")
    if g:
        return Evidence("syscall_gadget", f"{g.insns} at {_hex(g.vaddr)}", addr=g.vaddr)
    return None


@signal("pop_rax_gadget")
def _pop_rax(report: ReconReport) -> Evidence | None:
    g = _gadget_of_kind(report, "pop_rax")
    if g:
        return Evidence("pop_rax_gadget", f"pop rax ; ret at {_hex(g.vaddr)}", addr=g.vaddr)
    return None


# --- heap smell (flag-only, never an archetype) -------------------------------


@signal("heap_use")
def _heap_use(report: ReconReport) -> Evidence | None:
    names = {i.name for i in report.imports}
    if "malloc" in names and ("free" in names or "realloc" in names):
        return Evidence(
            "heap_use",
            "malloc/free present — heap activity (family not auto-classified; "
            "run `heap` for use-after-free / double-free / overflow detection)",
        )
    return None


def _hex(value: int | None) -> str:
    return "?" if value is None else f"0x{value:x}"
