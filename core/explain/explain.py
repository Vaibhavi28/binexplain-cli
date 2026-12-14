"""Turn static disassembly into a plain-language walkthrough (Feature 2).

We stand on the existing rizin engine (CLAUDE.md principle 1 — never rebuild a
disassembler): run bounded ``aa`` analysis, list the functions, and read each one's
instruction stream looking for a small, auditable set of behaviours — reading input,
running a command, a format-string sink, comparing against a magic constant, touching a
file. Each becomes a sentence a human can act on, with the address attached (principle 2).

Reachability is a static inference: a win-shaped function with no callers is reported as
"only reachable by hijacking control flow" — a hypothesis, flagged as one, not a promise.
"""

from __future__ import annotations

import re

from core.engines.base import EngineUnavailable
from core.engines.rizin import open_engine
from core.recon.tables import DANGEROUS_IMPORTS, READER_IMPORTS

from .models import CallOut, ExplainReport, FunctionExplanation, MagicConstant

# Compiler/runtime scaffolding we never bother a human with.
_SKIP_FUNCS = frozenset(
    {
        "sym._init", "sym._fini", "entry0", "entry.init0", "sym.deregister_tm_clones",
        "sym.register_tm_clones", "sym.__do_global_dtors_aux", "sym.frame_dummy",
        "sym.__libc_csu_init", "sym.__libc_csu_fini", "sym._start", "sym.__stack_chk_fail",
        "sym.imp.__stack_chk_fail", "loc.imp.__cxa_finalize",
    }
)

# Callee behaviours we translate to plain English, keyed by the bare import name.
_EXEC = {"system", "execve", "execl", "execlp", "execvp", "popen"}
_FMT = {"printf", "fprintf", "snprintf", "sprintf", "vprintf", "vfprintf", "syslog", "dprintf"}
_FILE = {"fopen", "open", "fread", "fgets", "read", "sendfile", "cat"}
_COPY = {"strcpy", "strcat", "memcpy", "sprintf", "stpcpy", "strncpy", "memmove"}
_RANDOM = {"rand", "srand", "random"}
_PRINT = {"puts", "printf", "fputs", "write", "putchar"}

_WIN_HINTS = ("win", "flag", "shell", "getflag", "backdoor", "secret", "admin", "giveflag")
_NONWIN = ("vuln", "target")

_CALL_RE = re.compile(r"\bcall\s+(?:0x[0-9a-fA-F]+\s+)?([A-Za-z0-9_.]+)")
_IMM_RE = re.compile(r"0x[0-9a-fA-F]+")
_STR_FLAG_RE = re.compile(r"\bstr\.([A-Za-z0-9_]+)")
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def _clean(text: str) -> str:
    return _ANSI_RE.sub("", str(text)).strip()


def _callee(text: str) -> str | None:
    m = _CALL_RE.search(text)
    if m is None:
        return None
    name = m.group(1)
    # Normalise sym.imp.gets / sym.vuln / reloc.printf -> the bare callee name.
    for pfx in ("sym.imp.", "sym.", "reloc.", "loc.imp.", "loc.", "fcn."):
        if name.startswith(pfx):
            name = name[len(pfx):]
            break
    return name or None


def _is_win_name(name: str) -> bool:
    low = name.lower()
    return any(h in low for h in _WIN_HINTS) and not any(n in low for n in _NONWIN)


def _pretty_string(flag: str) -> str:
    """Rizin flattens a string literal into a flag like ``str.What_s_your_name``."""
    return flag.replace("_", " ").strip()


def _bare(name: str) -> str:
    for pfx in ("sym.imp.", "sym.", "reloc.", "loc.imp.", "loc.", "fcn."):
        if name.startswith(pfx):
            return name[len(pfx):]
    return name


def _display_name(name: str) -> str:
    """A human-facing function name: strip the ``sym.`` noise but keep ``main``."""
    return _bare(name)


def _classify_call(callee: str) -> tuple[str, str] | None:
    """Map a callee to ``(kind, plain-english note)`` — or None if not noteworthy."""
    if callee in READER_IMPORTS:
        extra = DANGEROUS_IMPORTS.get(callee, (None, ""))[1]
        return "reader", f"reads input from you using {callee}()" + (f" — {extra}" if extra else "")
    if callee in _EXEC:
        return "exec", f"runs a system command / shell via {callee}()"
    if callee in _COPY:
        note = DANGEROUS_IMPORTS.get(callee, (None, ""))[1]
        return "copy", f"copies memory with {callee}()" + (f" — {note}" if note else "")
    if callee in _FILE:
        return "file", f"opens or reads a file with {callee}()"
    if callee in _RANDOM:
        return "random", f"uses randomness ({callee}())"
    if callee in _FMT:
        return "format", f"prints via {callee}()"
    return None


def _func_at(functions: list[dict], addr: int) -> dict | None:
    """Which analyzed function contains ``addr`` (by [offset, offset+size))."""
    for f in functions:
        off = f.get("offset")
        size = f.get("size") or 0
        if isinstance(off, int) and off <= addr < off + size:
            return f
    return None


def _explain_function(engine, fn: dict, functions: list[dict]) -> FunctionExplanation:
    name = _display_name(fn.get("name", "?"))
    addr = fn.get("offset")
    exp = FunctionExplanation(name=name, vaddr=addr, size=fn.get("size"))

    ops = engine.function_disasm(addr) if isinstance(addr, int) else []
    # Did the most recent format-register load (rdi/rsi) point at a string literal? If so a
    # following printf prints a constant format; if not, it is a format-string sink.
    last_fmt_literal = False
    for op in ops:
        text = _clean(op.get("disasm") or op.get("opcode") or "")
        off = op.get("offset") if isinstance(op.get("offset"), int) else None
        exp.asm.append(f"{off:#x}  {text}" if off is not None else text)

        # String-literal references (banners, prompts, /bin/sh, format strings).
        for sm in _STR_FLAG_RE.finditer(text):
            s = _pretty_string(sm.group(1))
            if s and s not in exp.strings:
                exp.strings.append(s)
        # Track whether the most recent format-register load was a string literal, so a
        # following printf can be told apart from a format-string sink (user-controlled
        # format). Heuristic, so the sink stays a flagged hypothesis.
        if text.startswith("lea") and "str." in text:
            last_fmt_literal = True

        # Compare-against-immediate => a gate / magic constant. Only ``cmp`` (not ``sub``,
        # which is usually a stack-frame adjustment like ``sub rsp, 0x50``).
        if text.startswith("cmp"):
            for h in _IMM_RE.findall(text):
                v = int(h, 16)
                if v >= 0x20 and v not in (0xFF, 0xFFFFFFFF):  # skip char/byte bounds and -1
                    exp.magic_constants.append(MagicConstant(value=v, vaddr=off, context=text))

        if op.get("type") == "call" or text.startswith("call"):
            callee = _callee(text)
            if callee is None:
                last_fmt_literal = False
                continue
            info = _classify_call(callee)
            if callee in _FMT:
                # A printf-family call whose format arg was NOT a string literal is a
                # format-string sink (the user controls the format).
                if not last_fmt_literal and off is not None:
                    exp.fmt_sinks.append(off)
                    exp.calls.append(
                        CallOut(
                            target=callee, vaddr=off, kind="format",
                            note=f"format-string SINK: {callee}() called with a "
                            "non-constant format — user input is the format string",
                        )
                    )
                elif info is not None and callee not in _PRINT:
                    kind, note = info
                    exp.calls.append(CallOut(target=callee, vaddr=off, kind=kind, note=note))
            elif info is not None:
                kind, note = info
                exp.calls.append(CallOut(target=callee, vaddr=off, kind=kind, note=note))
            if callee in DANGEROUS_IMPORTS and callee not in exp.dangerous:
                exp.dangerous.append(callee)
            last_fmt_literal = False

    # Who calls this? Map each caller instruction back to its enclosing function.
    callers: list[str] = []
    if isinstance(addr, int):
        for src in engine.xrefs_to(addr):
            owner = _func_at(functions, src)
            cname = _display_name(owner.get("name", "")) if owner else None
            if cname and cname != name and cname not in callers:
                callers.append(cname)
    exp.callers = callers
    exp.is_win_target = _is_win_name(name)
    exp.reachable_only_by_hijack = exp.is_win_target and not callers and name != "main"

    exp.headline = _headline(exp)
    exp.details = _details(exp)
    return exp


def _headline(exp: FunctionExplanation) -> str:
    verbs: list[str] = []
    if any(c.kind == "reader" for c in exp.calls):
        verbs.append("reads your input")
    if exp.fmt_sinks:
        verbs.append("has a format-string bug")
    if any(c.kind == "exec" for c in exp.calls):
        verbs.append("runs a shell/command")
    if any(c.kind == "file" for c in exp.calls):
        verbs.append("reads a file")
    if exp.magic_constants:
        verbs.append("checks a value against a fixed number")
    if any(c.kind == "copy" for c in exp.calls):
        verbs.append("copies memory unsafely")
    if not verbs:
        verbs.append("helper / glue code" if not exp.is_win_target else "the prize")
    gist = ", ".join(verbs)
    if exp.is_win_target:
        gist = f"looks like the goal — {gist}"
    return gist


def _details(exp: FunctionExplanation) -> list[str]:
    out: list[str] = []
    for c in exp.calls:
        at = f" (at {c.vaddr:#x})" if c.vaddr is not None else ""
        out.append(c.note + at)
    for mc in exp.magic_constants[:6]:
        at = f" (at {mc.vaddr:#x})" if mc.vaddr is not None else ""
        out.append(f"compares something against {mc.value:#x} ({mc.value}){at}")
    if exp.reachable_only_by_hijack:
        out.append(
            "nothing in the program calls this — you can only get here by hijacking "
            "control flow (a classic ret2win target)"
        )
    elif exp.callers:
        out.append("called by " + ", ".join(f"{c}()" for c in exp.callers))
    return out


def _significant(fn: dict) -> bool:
    name = fn.get("name", "")
    if name in _SKIP_FUNCS:
        return False
    if name.startswith("sym.imp.") or name.startswith("loc.imp."):
        return False  # import thunks, not real code
    if name.startswith("fcn.") and (fn.get("size") or 0) < 16:
        return False  # tiny unnamed stubs
    return True


def _worth_showing(exp: FunctionExplanation) -> bool:
    """Keep ``main`` and win targets always; drop glue functions with nothing to say."""
    if exp.name == "main" or exp.is_win_target:
        return True
    return bool(exp.calls or exp.magic_constants or exp.strings or exp.dangerous)


def _overview(report: ExplainReport, win_funcs: list[FunctionExplanation]) -> list[str]:
    lines: list[str] = []
    n = len(report.functions)
    lines.append(f"This binary has {n} function(s) worth looking at.")
    sinks = [f.name for f in report.functions if f.fmt_sinks]
    if sinks:
        lines.append(
            "Format-string bug(s) found in: " + ", ".join(f"{s}()" for s in sinks)
            + " — these let you read or write memory through the format string."
        )
    dangerous = sorted({d for f in report.functions for d in f.dangerous})
    if dangerous:
        lines.append("Risky library calls in play: " + ", ".join(dangerous) + ".")
    for w in win_funcs:
        if w.reachable_only_by_hijack:
            lines.append(
                f"{w.name}() looks like the win/goal and is only reachable by hijacking "
                "control flow — aim your overflow/ROP at it."
            )
    if not sinks and not dangerous and not win_funcs:
        lines.append("No obvious bug class jumped out statically; try `dynamic` / `solve`.")
    return lines


def run_explain(path: str, *, want_asm: bool = False) -> ExplainReport:
    """Build a plain-language walkthrough of ``path``. Never raises — degrades to notes."""
    report = ExplainReport(path=path)
    try:
        with open_engine(path) as engine:
            report.engine = getattr(engine, "name", "")
            info = engine.info()
            if not info or not info.get("bin"):
                report.notes.append(
                    "this does not look like a recognised executable — nothing to explain"
                )
                return report
            if not engine.analyze():
                report.notes.append(
                    "this backend cannot analyze code (install rizin + 'pip install rzpipe' "
                    "for the full walkthrough); only static facts are available"
                )
                return report
            functions = engine.functions()
            if not functions:
                report.notes.append("no functions were recovered from the binary")
                return report
            for fn in functions:
                if not _significant(fn):
                    continue
                exp = _explain_function(engine, fn, functions)
                if not want_asm:
                    exp.asm = []
                if _worth_showing(exp):
                    report.functions.append(exp)
    except EngineUnavailable as exc:
        report.notes.append(str(exc))
        return report
    except Exception as exc:  # explain is best-effort; never crash the CLI
        report.notes.append(f"explain degraded: {exc.__class__.__name__}: {exc}")
        return report

    # Order: main first, then win targets, then the rest — the reading order a human wants.
    def _rank(f: FunctionExplanation) -> tuple[int, int]:
        if f.name == "main":
            return (0, f.vaddr or 0)
        if f.is_win_target:
            return (1, f.vaddr or 0)
        return (2, f.vaddr or 0)

    report.functions.sort(key=_rank)
    win_funcs = [f for f in report.functions if f.is_win_target]
    report.overview = _overview(report, win_funcs)
    return report
