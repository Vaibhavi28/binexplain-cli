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

from .decompiler import PseudocodeSource
from .models import (
    CallOut,
    CodeAnnotation,
    ExplainReport,
    FunctionExplanation,
    MagicConstant,
)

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


def _build_exploit_path(path: str, report: ExplainReport) -> list[str]:
    """Lead with the bug and how you'd exploit it, sourced from the Phase 1 classifier so
    explain stands on the SAME core as `analyze` (no second detection engine). A ranked
    hypothesis, labelled as one (principles 1, 3, 4). Never raises."""
    try:
        from core.archetypes import classify
        from core.recon import ReconOptions, run_recon

        recon = run_recon(path, ReconOptions(disasm=True))
        result = classify(recon)
    except Exception:
        return []

    lead: list[str] = []
    top = result.candidates[0] if result.candidates else None
    if top is not None:
        lead.append(f"Most likely: {top.title} ({top.confidence} confidence) — {top.summary}")
        for ev in top.evidence[:3]:
            lead.append(f"  evidence: {ev.detail}")
        if top.unknowns:
            lead.append("  you still need to pin down: " + "; ".join(top.unknowns[:3]))
        rest = [c.title for c in result.candidates[1:4]]
        if rest:
            lead.append("Also in play: " + ", ".join(rest))
    for s in result.smells[:2]:
        lead.append(f"Smell (unconfirmed): {s.detail}")
    return lead


def _explain_function(
    engine, fn: dict, functions: list[dict], source: PseudocodeSource | None = None
) -> FunctionExplanation:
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

    # Attach decompiled pseudocode (if a backend is available) and annotate the lines where
    # the behaviours we found actually happen — "Ghidra-quality decompilation explained in
    # plain English" is the tool's whole differentiator.
    if source is not None and isinstance(addr, int):
        lines = source.for_function(addr)
        if lines:
            exp.pseudocode = lines
            exp.code_annotations = _annotate(exp, lines)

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


def _is_bug_call(c: CallOut) -> bool:
    """Does this call site carry the actual vulnerability (vs merely being the prize)?"""
    if c.kind == "format" and "SINK" in c.note:
        return True  # printf(user) — format-string write/read primitive
    if c.kind == "copy":
        return True  # strcpy/memcpy with no bound
    if c.kind == "reader" and c.target in DANGEROUS_IMPORTS:
        return True  # gets / scanf("%s") — unbounded read into a fixed buffer
    return False


def _find_code_line(lines: list[str], needle: str, used: set[int]) -> int | None:
    """First pseudocode line index containing ``needle`` that is not already annotated."""
    for i, ln in enumerate(lines):
        if i in used:
            continue
        if needle in ln:
            return i
    # Allow re-use of a line if every match is taken (still better than no anchor).
    for i, ln in enumerate(lines):
        if needle in ln:
            return i
    return None


def _annotate(exp: FunctionExplanation, lines: list[str]) -> list[CodeAnnotation]:
    """Tie each detected behaviour to the pseudocode line it happens on, so a beginner can
    see *where* in the code the bug lives (CLAUDE.md principle 2). Best effort: a behaviour
    whose line cannot be located is simply left unanchored (the summary bullet still has
    the address)."""
    anns: list[CodeAnnotation] = []
    used: set[int] = set()
    for c in exp.calls:
        idx = _find_code_line(lines, c.target + "(", used)
        if idx is None:
            idx = _find_code_line(lines, c.target, used)
        if idx is None:
            continue
        used.add(idx)
        is_bug = _is_bug_call(c)
        anns.append(
            CodeAnnotation(
                line=idx,
                note=("⚑ BUG — " if is_bug else "") + c.note,
                kind="bug" if is_bug else c.kind,
                is_bug=is_bug,
            )
        )
    for mc in exp.magic_constants:
        idx = _find_code_line(lines, hex(mc.value), used)
        if idx is None:
            idx = _find_code_line(lines, str(mc.value), used)
        if idx is None:
            continue
        used.add(idx)
        anns.append(
            CodeAnnotation(
                line=idx,
                note=f"gate: compares against {mc.value:#x} ({mc.value}) — the value the "
                "challenge wants here",
                kind="gate",
            )
        )
    anns.sort(key=lambda a: a.line)
    return anns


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
            # Scan the binary's strings for encoded/keyed content (base64 blobs, JWTs, …)
            # so `explain` surfaces them in plain language alongside the code walkthrough.
            try:
                from core.decode import scan_encoded

                report.encoded_strings = scan_encoded(engine.strings())
            except Exception:
                report.encoded_strings = []
            functions = engine.functions()
            if not functions:
                report.notes.append("no functions were recovered from the binary")
                return report
            # Pick a decompiler backend once, probing on main() when we can find it, so a
            # missing plugin is not re-probed for every function.
            probe_addr = _probe_addr(functions)
            source = PseudocodeSource.resolve(engine, path, probe_addr)
            report.decompiler = source.label
            for fn in functions:
                if not _significant(fn):
                    continue
                exp = _explain_function(engine, fn, functions, source)
                if not want_asm:
                    exp.asm = []
                if _worth_showing(exp):
                    report.functions.append(exp)
            if not source.label:
                if source.unusable_backend:
                    report.notes.append(
                        f"{source.unusable_backend} ran but could not produce pseudocode "
                        "aligned to this binary (it may be stripped or packed) — showing the "
                        "plain-language summary only."
                    )
                else:
                    report.notes.append(
                        "no decompiler backend found — showing the plain-language summary "
                        "only. For annotated pseudocode, install rz-ghidra (rizin's 'pdg'), "
                        "use a rizin build with 'pdc', or put Ghidra's analyzeHeadless on "
                        "PATH (or set $GHIDRA_HOME)."
                    )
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
    report.exploit_path = _build_exploit_path(path, report)
    return report


def _probe_addr(functions: list[dict]) -> int | None:
    """The address to probe the decompiler on: prefer ``main``, else the first real func."""
    for fn in functions:
        if fn.get("name", "").endswith("main") and isinstance(fn.get("offset"), int):
            return fn["offset"]
    for fn in functions:
        if _significant(fn) and isinstance(fn.get("offset"), int):
            return fn["offset"]
    return None
