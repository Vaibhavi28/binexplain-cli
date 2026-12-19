"""Human-facing rendering of a ReconReport. All UI lives here (core/ stays UI-free).

Every panel/table is marked ``[FACT]`` — Phase 0 reports deterministic facts only
(CLAUDE.md principle 3). Addresses render in hex; the model keeps raw ints for JSON.
"""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from core.archetypes import ClassificationResult
from core.behavior import TraceReport
from core.dynamic import DynamicReport
from core.fuzz import FuzzReport
from core.recon import ReconReport

_FACT = "[dim]\\[FACT][/dim]"

_CONF_STYLE = {"high": "green bold", "medium": "yellow bold", "low": "dim"}


def _hex(value: int | None) -> str:
    return "-" if value is None else f"0x{value:x}"


def _yn(value: bool | None, *, good_when: bool) -> Text:
    """Color a boolean protection: green when it is in the protective state."""
    if value is None:
        return Text("?", style="yellow")
    label = "yes" if value else "no"
    protective = value == good_when
    return Text(label, style="green" if protective else "red bold")


def render_report(report: ReconReport, console: Console) -> None:
    f = report.file
    if f is None:
        console.print("[red]no report[/red]")
        return

    # --- header -----------------------------------------------------------
    header = Table.grid(padding=(0, 2))
    header.add_column(style="bold cyan")
    header.add_column()
    header.add_row("path", str(f.path))
    header.add_row(
        "format",
        f"{f.format or '?'}  {f.arch or '?'}/{f.bits or '?'}-bit  {f.endian or '?'}-endian",
    )
    header.add_row("linking", f"{f.linking or '?'}  (stripped: {f.stripped})")
    if f.interp:
        header.add_row("interp", f.interp)
    header.add_row("engine", report.engine or "none")
    console.print(Panel(header, title=f"binexplain recon {_FACT}", title_align="left"))

    if f.bintype is None:
        console.print(
            Panel(
                "Not a recognized executable format — partial facts only.",
                style="yellow",
                title="degraded",
            )
        )
        _render_notes(report, console)
        return

    _render_protections(report, console)
    _render_dangerous_imports(report, console)
    _render_reader_call_sites(report, console)
    _render_symbols(report, console)
    _render_sections(report, console)
    _render_strings(report, console)
    _render_encoded_strings(getattr(report, "encoded_strings", []), console)
    _render_gadgets(report, console)
    _render_notes(report, console)


def _render_protections(report: ReconReport, console: Console) -> None:
    p = report.protections
    if p is None:
        return
    t = Table(title=f"checksec {_FACT}", title_justify="left", show_header=False)
    t.add_column("prot", style="bold")
    t.add_column("state")
    t.add_column("evidence", style="dim")
    t.add_row("NX", _yn(p.nx, good_when=True), "")
    t.add_row("PIE", _yn(p.pie, good_when=True), "")
    relro_style = "green" if p.relro == "full" else "red" if p.relro == "none" else "yellow"
    t.add_row("RELRO", Text(str(p.relro or "?"), style=relro_style), "")
    t.add_row("Canary", _yn(p.canary, good_when=True), p.canary_evidence or "")
    t.add_row("FORTIFY", _yn(p.fortify, good_when=True), p.fortify_evidence or "")
    if p.rpath:
        t.add_row("RPATH", Text(p.rpath, style="yellow"), "")
    console.print(t)


def _render_dangerous_imports(report: ReconReport, console: Console) -> None:
    dang = report.dangerous_imports
    benign = len(report.imports) - len(dang)
    if not dang:
        if report.imports:
            console.print(f"[dim]imports: {len(report.imports)} (none flagged dangerous)[/dim]")
        return
    t = Table(title=f"dangerous imports {_FACT}", title_justify="left")
    t.add_column("symbol", style="red bold")
    t.add_column("plt", style="cyan")
    t.add_column("category")
    t.add_column("why", style="dim")
    for imp in dang:
        t.add_row(imp.name, _hex(imp.plt), imp.category or "", imp.note or "")
    console.print(t)
    console.print(f"[dim]+ {benign} other imports[/dim]")


def _render_reader_call_sites(report: ReconReport, console: Console) -> None:
    if not report.reader_call_sites:
        return
    console.print(f"[bold]input-reader call sites {_FACT}[/bold]")
    for site in report.reader_call_sites:
        where = site.func_name or "?"
        console.print(
            f"  [red bold]{site.reader}[/red bold] "
            f"@ [cyan]{_hex(site.call_vaddr)}[/cyan] "
            f"in [green]{where}[/green] "
            f"([magenta]{site.category or '?'}[/magenta])"
        )
        for line in site.disasm:
            marker = "[red bold]>[/red bold]" if line.is_reader_call else " "
            addr = _hex(line.vaddr)
            style = "white" if line.is_reader_call else "dim"
            console.print(f"    {marker} [cyan]{addr}[/cyan]  [{style}]{line.text}[/{style}]")


def _render_symbols(report: ReconReport, console: Console) -> None:
    if report.win_candidates:
        t = Table(title=f"win() candidates {_FACT}", title_justify="left")
        t.add_column("symbol", style="green bold")
        t.add_column("vaddr", style="cyan")
        t.add_column("type")
        for s in report.win_candidates:
            t.add_row(s.name, _hex(s.vaddr), s.type or "")
        console.print(t)
    if report.symbols:
        defined = sum(1 for s in report.symbols if not s.is_imported)
        console.print(
            f"[dim]symbols: {len(report.symbols)} "
            f"({defined} defined, {len(report.symbols) - defined} imported)[/dim]"
        )


def _render_sections(report: ReconReport, console: Console) -> None:
    if not report.sections:
        return
    t = Table(title=f"sections {_FACT}", title_justify="left")
    t.add_column("name")
    t.add_column("vaddr", style="cyan")
    t.add_column("vsize", style="cyan")
    t.add_column("perm")
    for s in report.sections:
        perm = Text(s.perm or "", style="red bold" if s.writable_exec else "")
        if s.writable_exec:
            perm.append("  RWX!", style="red bold")
        t.add_row(s.name, _hex(s.vaddr), _hex(s.vsize), perm)
    console.print(t)


def _render_strings(report: ReconReport, console: Console) -> None:
    if not report.strings:
        return
    t = Table(title=f"interesting strings {_FACT}", title_justify="left")
    t.add_column("category", style="magenta")
    t.add_column("vaddr", style="cyan")
    t.add_column("section", style="dim")
    t.add_column("value")
    for s in sorted(report.strings, key=lambda x: x.category):
        t.add_row(s.category, _hex(s.vaddr), s.section or "", s.value)
    console.print(t)


def _render_encoded_strings(findings: list, console: Console) -> None:
    """Surface strings inside the binary that look encoded/keyed, with decode commands."""
    if not findings:
        return
    console.print("[bold]encoded / keyed strings[/bold] [dim](scanned from the binary's "
                  "strings — decode commands included)[/dim]")
    conf_style = {"high": "green", "medium": "yellow", "low": "dim"}
    for fnd in findings:
        addr = f"@ {fnd.vaddr:#x}" if fnd.vaddr is not None else ""
        style = "red" if fnd.needs_key else conf_style.get(fnd.confidence, "white")
        suffix = " [red](needs a key)[/red]" if fnd.needs_key else f" [dim]({fnd.confidence})[/dim]"
        console.print(f"  [{style}]{fnd.encoding}[/{style}] {addr}{suffix}  {fnd.value!r}")
        console.print(f"     [dim]{fnd.note}[/dim]")
        if fnd.decoded_preview:
            console.print(f"     [green]→ decodes to:[/green] {fnd.decoded_preview!r}")
        if fnd.command and not fnd.needs_key:
            console.print(f"     [green dim]decode with:[/green dim] [dim]{fnd.command}[/dim]")
    console.print()


def _render_gadgets(report: ReconReport, console: Console) -> None:
    if not report.gadgets_searched:
        return
    if not report.gadgets:
        console.print("[dim]gadgets: none found[/dim]")
        return
    t = Table(title=f"ROP gadgets {_FACT}", title_justify="left")
    t.add_column("vaddr", style="cyan")
    t.add_column("kind", style="magenta")
    t.add_column("insns")
    for g in report.gadgets:
        t.add_row(_hex(g.vaddr), g.kind, g.insns)
    console.print(t)
    console.print("[dim]curated set — run with -G/--gadgets for full enumeration[/dim]")


def _render_notes(report: ReconReport, console: Console) -> None:
    if report.notes:
        body = "\n".join(f"• {n}" for n in report.notes)
        console.print(Panel(body, title="notes", style="dim", title_align="left"))


def render_classification(result: ClassificationResult, console: Console) -> None:
    """Render the Phase 1 ranked exploit hypotheses (HYPOTHESIS, not fact)."""
    if result.candidates:
        console.print(
            "\n[bold]exploit hypotheses[/bold] "
            "[dim]\\[HYPOTHESIS — ranked; static analysis underdetermines runtime][/dim]"
        )
        for i, c in enumerate(result.candidates, 1):
            style = _CONF_STYLE.get(c.confidence, "white")
            console.print(
                f"  {i}. [{style}]{c.title}[/{style}] "
                f"[dim]({c.confidence})[/dim] — {c.summary}"
            )
            for ev in c.evidence:
                console.print(f"       [green]✓[/green] [dim]{ev.detail}[/dim]")
            if c.missing:
                console.print(
                    f"       [yellow]?[/yellow] [dim]would raise confidence: "
                    f"{', '.join(c.missing)}[/dim]"
                )
            for unk in c.unknowns:
                console.print(f"       [magenta]•[/magenta] [dim]unknown: {unk}[/dim]")

    if result.smells:
        console.print("\n[bold]smells[/bold] [dim](flag-only — not auto-classified)[/dim]")
        for s in result.smells:
            console.print(f"  [yellow]⚑[/yellow] {s.detail}")

    for note in result.notes:
        console.print(f"[dim]• {note}[/dim]")


_RUNTIME = "[dim]\\[RUNTIME FACT][/dim]"


def render_heap(report, console: Console) -> None:
    """Render heap analysis: ASSIST-ONLY hypotheses, never an auto-solve (principles 4/6)."""
    console.print(
        "\n[bold]heap analysis[/bold] "
        "[dim]\\[ASSIST-ONLY — heap is never auto-solved; these are hypotheses][/dim]"
    )
    if report.glibc_version:
        console.print(f"[dim]host glibc: {report.glibc_version}[/dim]")

    if report.call_sites:
        allocs = sum(1 for s in report.call_sites if s.func != "free")
        frees = sum(1 for s in report.call_sites if s.func == "free")
        console.print(
            f"[dim]allocator activity: {allocs} alloc call(s), {frees} free call(s)[/dim]"
        )

    if not report.bugs:
        for note in report.notes:
            console.print(f"[dim]• {note}[/dim]")
        return

    for i, b in enumerate(report.bugs, 1):
        style = _CONF_STYLE.get(b.confidence, "white")
        where = f" in {b.func_name}" if b.func_name else ""
        console.print(
            f"\n  {i}. [{style}]{b.title}[/{style}] [dim]({b.confidence})[/dim]"
            f" at {_hex(b.vaddr)}{where}"
        )
        console.print(f"       [green]✓[/green] [dim]{b.pattern}[/dim]")
        for ev in b.evidence:
            console.print(f"         [dim]· {ev}[/dim]")
        if b.explanation:
            console.print(f"       [white]what:[/white] [dim]{b.explanation}[/dim]")
        if b.primitive:
            console.print(f"       [cyan]primitive:[/cyan] {b.primitive}")
        if b.technique:
            console.print(f"       [cyan]technique:[/cyan] [dim]{b.technique}[/dim]")
        if b.hardening:
            console.print(f"       [yellow]⚑ hardening:[/yellow] [dim]{b.hardening}[/dim]")
        if b.exploit_path:
            console.print("       [white]human exploit path:[/white]")
            for step in b.exploit_path:
                console.print(f"         [dim]{step}[/dim]")
        for unk in b.unknowns:
            console.print(f"       [magenta]•[/magenta] [dim]unknown: {unk}[/dim]")

    dyn = report.dynamic
    if dyn is not None and dyn.ran:
        console.print("\n[bold]runtime corroboration[/bold] " + _RUNTIME)
        if dyn.glibc_error:
            console.print(f"  [green]✓[/green] glibc aborted: [yellow]{dyn.glibc_error}[/yellow]")
            console.print(f"       [dim]corroborates: {dyn.confirms}[/dim]")
        console.print(f"  [dim]{dyn.note}[/dim]")

    for note in report.notes:
        console.print(f"[dim]• {note}[/dim]")


def _snippet(text: str, truncated: bool, limit: int = 200) -> str:
    s = text.replace("\n", "\\n")
    if len(s) > limit:
        s = s[:limit] + "…"
    elif truncated:
        s += "…"
    return s


def render_dynamic(report: DynamicReport, console: Console) -> None:
    """Render the Phase 3 dynamic report. Runtime observations are facts; the
    win-function ranking is a hypothesis (confidence lives in the scores)."""
    c = report.capabilities
    caps = Table.grid(padding=(0, 2))
    caps.add_column(style="bold cyan")
    caps.add_column()

    def _cap(ok: bool, detail: str | None) -> str:
        mark = "[green]✓[/green]" if ok else "[red]✗[/red]"
        return f"{mark} [dim]{detail or ''}[/dim]"

    caps.add_row("gdb", _cap(c.gdb, c.gdb_detail))
    caps.add_row("ptrace", _cap(c.ptrace, c.ptrace_detail))
    caps.add_row("ASLR-off", _cap(c.aslr_off, c.aslr_off_detail))
    caps.add_row("angr", _cap(c.angr, c.angr_detail))
    console.print(
        Panel(caps, title=f"dynamic capabilities {_RUNTIME}", title_align="left")
    )

    _render_baseline(report, console)
    _render_crash(report, console)
    _render_win_probes(report, console)
    _render_leak(report, console)

    for note in report.notes:
        console.print(f"[dim]• {note}[/dim]")


def _render_baseline(report: DynamicReport, console: Console) -> None:
    o = report.baseline
    if o is None:
        return
    if o.timed_out:
        state = Text("timed out (killed)", style="yellow bold")
    elif o.crashed:
        state = Text(f"crashed: {o.signal_name}", style="red bold")
    elif o.signal is not None:
        state = Text(f"signalled: {o.signal_name}", style="yellow")
    else:
        state = Text(f"exited {o.exit_code}", style="green")
    t = Table.grid(padding=(0, 2))
    t.add_column(style="bold")
    t.add_column()
    t.add_row("result", state)
    t.add_row("aslr", "off" if o.aslr_off else "[yellow]on (addresses vary)[/yellow]")
    if o.duration_s is not None:
        t.add_row("time", f"{o.duration_s:g}s")
    if o.stdout:
        t.add_row("stdout", _snippet(o.stdout, o.stdout_truncated))
    if o.stderr:
        t.add_row("stderr", f"[dim]{_snippet(o.stderr, o.stderr_truncated)}[/dim]")
    console.print(Panel(t, title=f"baseline run {_RUNTIME}", title_align="left"))


def _render_crash(report: DynamicReport, console: Console) -> None:
    ct = report.crash
    if ct is None:
        return
    lines = [f"signal: [red bold]{ct.signal_name}[/red bold]"]
    if ct.control_hijack:
        lines.append(
            f"[red bold]CONTROL-FLOW HIJACK[/red bold] — PC redirected to "
            f"{_hex(ct.fault_pc)} (unmapped). RIP is attacker-controlled."
        )
    else:
        lines.append(f"faulting PC: {_hex(ct.fault_pc)}  accessing {_hex(ct.fault_addr)}")
    if ct.disasm_at_pc:
        lines.append(f"at PC: [white]{ct.disasm_at_pc}[/white]")
    if ct.registers:
        regs = "  ".join(f"{k}={_hex(v)}" for k, v in ct.registers.items())
        lines.append(f"[dim]{regs}[/dim]")
    console.print(
        Panel("\n".join(lines), title=f"crash trace {_RUNTIME}", style="red", title_align="left")
    )


def _render_win_probes(report: DynamicReport, console: Console) -> None:
    probes = report.win_probes
    if not probes:
        return
    any_probed = any(p.probed for p in probes)
    title = (
        "win-function probes [dim]\\[ranking=HYPOTHESIS, captured/crash=RUNTIME FACT][/dim]"
        if any_probed
        else "win-function ranking [dim]\\[HYPOTHESIS — not probed][/dim]"
    )
    t = Table(title=title, title_justify="left")
    t.add_column("#", style="dim")
    t.add_column("function", style="green bold")
    t.add_column("vaddr", style="cyan")
    t.add_column("score", justify="right")
    t.add_column("redirect")
    t.add_column("captured")
    shown = [p for p in probes if p.probed or p.leak_score > 0][:12]
    for i, p in enumerate(shown, 1):
        if p.prints_flag:
            redirect = Text("PRINTS FLAG", style="green bold")
        elif p.crashed:
            redirect = Text(f"crashed {p.signal_name or ''}".strip(), style="red")
        elif p.probed:
            redirect = Text("ran", style="dim")
        else:
            redirect = Text(p.note or "—", style="dim")
        cap = _snippet(p.captured, p.captured_truncated, 60) if p.captured else ""
        cap_style = "green" if p.prints_flag else "white"
        t.add_row(
            str(i), p.name, _hex(p.vaddr), f"{p.leak_score:g}", redirect,
            Text(cap, style=cap_style),
        )
    console.print(t)
    extra = len(probes) - len(shown)
    if extra > 0:
        console.print(f"[dim]+ {extra} more function entries (lower rank)[/dim]")


def _render_leak(report: DynamicReport, console: Console) -> None:
    lk = report.leak
    if lk is None:
        return
    style = {"found": "green", "timeout": "yellow", "error": "red"}.get(lk.status, "dim")
    lines = [f"status: [{style} bold]{lk.status}[/{style} bold] — [dim]{lk.detail or ''}[/dim]"]
    if lk.target is not None:
        lines.append(f"target: {lk.target_name or '?'} @ {_hex(lk.target)}")
    if lk.status == "found" and lk.stdin_printable is not None:
        lines.append(f"reaching stdin: [white]{lk.stdin_printable}[/white]")
        if lk.stdin_hex:
            ell = "…" if len(lk.stdin_hex) > 120 else ""
            lines.append(f"[dim]hex: {lk.stdin_hex[:120]}{ell}[/dim]")
    if lk.elapsed_s is not None:
        lines.append(f"[dim]{lk.elapsed_s:g}s / {lk.timeout_s:g}s budget[/dim]")
    console.print(
        Panel(
            "\n".join(lines),
            title="symbolic leak-finder [dim]\\[angr][/dim]",
            title_align="left",
        )
    )


_OUTCOME_STYLE = {
    "solved": "green bold",
    "unsolved": "red bold",
    "scaffolded": "yellow bold",
    "skipped": "dim",
}


_EXPLOIT_STYLE = {"likely": "red bold", "maybe": "yellow", "unlikely": "dim"}


def render_fuzz(report: FuzzReport, console: Console) -> None:
    """Render a fuzzing-discovery campaign: mode, crashes found, triage, honest next-step."""
    caps = report.capabilities
    if not caps.afl_present:
        console.print(f"[red]fuzzing unavailable:[/red] {caps.afl_detail}")
        console.print(f"[dim]{report.next_step}[/dim]")
        return

    cov = "coverage-guided" if caps.coverage else "blind (no coverage)"
    console.print(
        f"[bold]fuzz[/bold] {report.path}\n"
        f"[dim]mode[/dim] {caps.mode} [dim]({cov})[/dim]  "
        f"[dim]budget[/dim] {report.budget_s:g}s  "
        f"[dim]ran[/dim] {report.elapsed_s:g}s"
        + (f"  [dim]execs[/dim] {report.execs}" if report.execs is not None else "")
    )
    if not caps.crash_detection_reliable:
        console.print(f"[yellow]warning:[/yellow] [dim]{caps.crash_detection_detail}[/dim]")

    if report.unique_crashes == 0:
        console.print(f"\n[yellow]no crash found[/yellow] [dim]({report.blocker})[/dim]")
        console.print(f"[dim]next:[/dim] {report.next_step}")
        _render_fuzz_notes(report, console)
        return

    console.print(
        f"\n[green]{report.unique_crashes} unique crash(es)[/green] "
        f"[dim](from {report.crashes_found} crashing input(s))[/dim]"
    )
    table = Table(show_header=True, header_style="bold", box=None, pad_edge=False)
    table.add_column("exploitable")
    table.add_column("signal")
    table.add_column("site")
    table.add_column("len")
    table.add_column("evidence")
    for c in report.crashes:
        style = _EXPLOIT_STYLE.get(c.exploitability, "")
        prim = c.reasons[0] if c.reasons else ""
        table.add_row(
            Text(c.exploitability, style=style),
            c.signal_name or "?",
            c.crash_site or "?",
            str(c.input_len),
            _snippet(prim, False, limit=80),
        )
    console.print(table)

    best = report.best_crash
    if best is not None and best.input_path:
        console.print(f"[dim]top crasher saved at[/dim] {best.input_path}")
    console.print(f"\n[bold]next:[/bold] {report.next_step}")
    _render_fuzz_notes(report, console)


def _render_fuzz_notes(report: FuzzReport, console: Console) -> None:
    for note in report.notes:
        console.print(f"[dim]note: {note}[/dim]")


def render_solve(sr, console: Console, *, script_path: str | None = None) -> None:
    """Render the end-to-end ``solve`` pipeline: ranking, dynamic phase, then the result."""
    if sr.ranked:
        ranked = ", ".join(f"{a} ({c})" for a, c in sr.ranked[:5])
        console.print(f"[bold]ranked archetypes[/bold] [dim]{ranked}[/dim]")
    # If a verified solve came from a class that was NOT the classifier's top pick, say so
    # plainly so the ranking line above is never read as "what solved it".
    res = getattr(sr, "result", None)
    if res is not None and res.outcome == "solved" and res.archetype:
        classifier_top = sr.ranked[0][1] if sr.ranked else ""
        if classifier_top == "solved" and len(sr.ranked) > 1:
            console.print(
                f"[green]solved via[/green] [bold]{res.archetype}[/bold] "
                f"[dim](surfaced above the classifier's static ranking)[/dim]"
            )
    if sr.confirmed_win_functions:
        wins = ", ".join(sr.confirmed_win_functions)
        console.print(f"[green]dynamic: confirmed flag-printer(s)[/green] [dim]{wins}[/dim]")
    for note in sr.dynamic_notes:
        console.print(f"[dim]dynamic: {note}[/dim]")
    if sr.result is not None:
        render_exploit(sr.result, console, script_path=script_path)


def render_exploit(result, console: Console, *, script_path: str | None = None) -> None:
    """Render a Phase 5 autopwn result. SOLVED is only shown when verified."""
    from core.exploit import Outcome

    # Solver-first default: an unsolved run is a single honest line naming the blocker,
    # not a scaffold. (Opt in to a scaffold with --scaffold.)
    if result.outcome == Outcome.UNSOLVED.value:
        console.print(f"[red bold]unsolved[/red bold]: {result.blocker or result.summary}")
        if result.offset is not None:
            console.print(f"[dim]  (saved-RIP offset {result.offset} found)[/dim]")
        return

    style = _OUTCOME_STYLE.get(result.outcome, "white")
    badge = result.outcome.upper()
    head = Table.grid(padding=(0, 2))
    head.add_column(style="bold cyan")
    head.add_column()
    head.add_row("archetype", result.archetype or "?")
    head.add_row("target", result.target)
    head.add_row("result", Text(badge, style=style))
    if result.offset is not None:
        head.add_row("offset", str(result.offset))
    head.add_row("summary", result.summary)
    console.print(Panel(head, title="binexplain autopwn", title_align="left"))

    if result.evidence:
        console.print("[bold]evidence[/bold]")
        for e in result.evidence:
            console.print(f"  [green]✓[/green] [dim]{e}[/dim]")

    if result.libc is not None:
        lc = result.libc
        console.print(
            f"[bold]libc[/bold] [dim]{lc.source}[/dim]\n"
            f"  leak {lc.leak_symbol}={_hex(lc.leak_value)} -> base {_hex(lc.base)} "
            f"system {_hex(lc.system)} /bin/sh {_hex(lc.bin_sh)}"
        )

    if result.badchar_warnings:
        console.print("[bold yellow]bad-char warnings[/bold yellow]")
        for w in result.badchar_warnings:
            console.print(f"  [yellow]⚠[/yellow] {w}")

    if result.outcome == Outcome.SOLVED.value:
        _render_flag(result, console)

    if result.primitive:
        console.print(
            Panel(result.primitive, title="here's the primitive — you drive", style="yellow",
                  title_align="left")
        )
    if result.transcript:
        console.print(f"[dim]transcript tail: {result.transcript[-160:]!r}[/dim]")

    for note in result.notes:
        console.print(f"[dim]• {note}[/dim]")

    if script_path:
        console.print(f"[cyan]exploit script written to {script_path}[/cyan]")
    else:
        console.print(
            "\n[bold]generated script[/bold] [dim](save with -o, or copy below)[/dim]"
        )
        console.print(Panel(result.script, title="exploit.py", title_align="left"))


def _is_local_target(target: str) -> bool:
    """A solve fired at our own sandboxed process (``local:...``), not a live server."""
    return not target.startswith("remote:")


def _remote_hint(target: str) -> str:
    """How to re-run the generated exploit against the real challenge server."""
    host, port = "<ip>", "<port>"
    if target.startswith("remote:"):
        _, _, rest = target.partition("remote:")
        h, _, p = rest.rpartition(":")
        host, port = (h or host), (p or port)
    return f"python3 exploit.py REMOTE HOST={host} PORT={port}"


def _render_flag(result, console: Console) -> None:
    """Render a verified solve's flag honestly (CLAUDE.md principle 4).

    A local run fires at our OWN sandboxed copy with a planted placeholder flag — that
    token is a verification sentinel, never the real CTF flag. We say so unmistakably and
    point the user at REMOTE mode for the real one. A remote solve's flag IS the real flag.
    """
    local = _is_local_target(result.target)
    hint = _remote_hint(result.target)

    if result.flag and not local:
        # Fired at the real service: this is the genuine flag.
        console.print(Panel(Text(result.flag, style="green bold"), title="FLAG",
                            title_align="left"))
        return

    if result.flag and local:
        # Local verification: the captured token is a planted placeholder, not the flag.
        body = Text()
        body.append("captured (LOCAL PLACEHOLDER — not the real flag):\n", style="yellow bold")
        body.append(result.flag + "\n\n", style="yellow")
        body.append(
            "This ran against a sandboxed copy of the binary with a dummy flag file we "
            "planted, so the exploit mechanism is proven to work end-to-end. The REAL flag "
            "lives on the challenge server — run the generated exploit against it:\n",
            style="white",
        )
        body.append(f"  {hint}", style="cyan bold")
        console.print(Panel(body, title="LOCAL TEST — placeholder flag",
                            style="yellow", title_align="left"))
        return

    # Solved with no flag string (a shell sentinel round-tripped, or no local flag file).
    body = Text()
    if local:
        body.append("Exploit mechanism VERIFIED locally", style="green bold")
        body.append(
            " — the payload worked against our sandboxed copy. There was no local flag to "
            "capture (this is expected and NOT a failure). Get the real flag by firing the "
            "generated exploit at the challenge server:\n",
            style="white",
        )
        body.append(f"  {hint}", style="cyan bold")
    else:
        body.append("Shell confirmed on the remote target", style="green bold")
        body.append(" (sentinel round-tripped) — you have code execution; grab the flag.",
                    style="white")
    console.print(Panel(body, title="VERIFIED", style="green", title_align="left"))


def render_explain(report, console: Console, *, want_asm: bool = False) -> None:
    """Render the plain-language ``explain`` walkthrough (Feature 2).

    Leads with the bug and the exploit path, then shows each significant function's
    decompiled pseudocode annotated in plain English (pointing at the exact bug line).
    """
    deco = report.decompiler or "no decompiler"
    console.print(
        Panel(
            f"[bold]{report.path}[/bold]  [dim]({report.engine or 'no engine'} · "
            f"decompiler: {deco})[/dim]",
            title="binexplain explain — plain-language walkthrough", title_align="left",
        )
    )
    for note in report.notes:
        console.print(f"[yellow]• {note}[/yellow]")

    if report.exploit_path:
        console.print(
            "\n[bold]The bug & how you'd exploit it[/bold] "
            "[dim]\\[HYPOTHESIS — ranked; static analysis underdetermines runtime][/dim]"
        )
        for line in report.exploit_path:
            style = "dim" if line.startswith("  ") else "white"
            console.print(f"  [{style}]{line.strip() if style == 'dim' else line}[/{style}]")
        console.print()

    if report.overview:
        console.print("[bold]The short version[/bold]")
        for line in report.overview:
            console.print(f"  {line}")
        console.print()

    _render_encoded_strings(getattr(report, "encoded_strings", []), console)

    if not report.functions:
        return

    for f in report.functions:
        head = f"[bold cyan]{f.name}()[/bold cyan]"
        if f.vaddr is not None:
            head += f" [dim]@ {f.vaddr:#x}[/dim]"
        tag = ""
        if f.reachable_only_by_hijack:
            tag = "  [magenta](win target — only reached by hijacking)[/magenta]"
        elif f.is_win_target:
            tag = "  [magenta](looks like the goal)[/magenta]"
        console.print(head + tag)
        console.print(f"  [italic]{f.headline}[/italic]")
        for d in f.details:
            console.print(f"    • {d}")
        if f.strings:
            shown = ", ".join(repr(s) for s in f.strings[:4])
            console.print(f"    [dim]strings: {shown}[/dim]")
        if f.pseudocode:
            _render_pseudocode(f, console)
        if want_asm and f.asm:
            console.print("    [dim]--- assembly ---[/dim]")
            for line in f.asm:
                console.print(f"      [dim]{line}[/dim]")
        console.print()


def _render_pseudocode(f, console: Console) -> None:
    """Render a function's decompiled pseudocode with plain-English annotations beside the
    lines they belong to, and a ``>>>`` marker on the exact bug line."""
    by_line: dict[int, list] = {}
    for a in f.code_annotations:
        by_line.setdefault(a.line, []).append(a)
    console.print("    [dim]--- decompiled (annotated) ---[/dim]")
    width = len(str(len(f.pseudocode)))
    for i, line in enumerate(f.pseudocode):
        anns = by_line.get(i, [])
        is_bug = any(a.is_bug for a in anns)
        marker = "[red bold]>>>[/red bold]" if is_bug else "   "
        num = f"[dim]{i + 1:>{width}}[/dim]"
        code_style = "white" if anns else "dim"
        console.print(f"    {marker} {num}  [{code_style}]{_escape(line)}[/{code_style}]")
        for a in anns:
            style = "red bold" if a.is_bug else "yellow"
            console.print(f"        {'  ' * 0}[{style}]↳ {a.note}[/{style}]")


def _escape(text: str) -> str:
    """Rich treats ``[...]`` as markup; pseudocode is plain text, so neutralise it."""
    return text.replace("[", "\\[")


def render_decode(result, console: Console) -> None:
    """Render the plain-language `decode` output (Feature 3)."""
    console.print(
        Panel(repr(result.original), title="binexplain decode — input", title_align="left")
    )
    if getattr(result, "key_needed", None) is not None:
        k = result.key_needed
        console.print(Panel(
            f"[bold]{k.kind}[/bold] — a key/secret is required.\n{k.note}"
            + (f"\n[dim]{k.preview}[/dim]" if k.preview else ""),
            title="keyed artifact (not fake-decoded)", style="yellow", title_align="left",
        ))
        return

    if result.steps:
        console.print("[bold]Peeled these layers (outermost first):[/bold]")
        for i, step in enumerate(result.steps, 1):
            console.print(f"  {i}. [cyan]{step.codec}[/cyan] — {step.reason}")
            console.print(f"     [dim]{step.preview!r}[/dim]")
            equiv = getattr(step, "equivalent", None)
            if equiv:
                console.print(f"     [green dim]equivalent:[/green dim] [dim]{equiv}[/dim]")
    else:
        console.print("[yellow]No standard encoding layer matched.[/yellow]")

    if result.final_text is not None:
        console.print(Panel(Text(result.final_text, style="green bold"), title="decoded",
                            title_align="left"))
    else:
        console.print(f"[bold]final bytes (hex)[/bold] [dim]{result.final_hex[:160]}"
                      f"{'…' if len(result.final_hex) > 160 else ''}[/dim]")

    if getattr(result, "cipher_candidates", None):
        console.print("[bold]top classical-cipher guesses[/bold] "
                      "[dim](ranked by readability)[/dim]")
        for c in result.cipher_candidates:
            line = f"  [cyan]{c.cipher}[/cyan] (score {c.score}) [dim]{c.preview!r}[/dim]"
            console.print(line)
            if c.equivalent:
                console.print(f"    [green dim]equivalent:[/green dim] [dim]{c.equivalent}[/dim]")
    if result.xor_candidates:
        console.print("[bold]top single-byte-XOR guesses[/bold]")
        for c in result.xor_candidates:
            console.print(f"  key {c.key:#04x} (score {c.score}) [dim]{c.preview!r}[/dim]")
    for s in result.suggestions:
        console.print(f"[dim]→ {s}[/dim]")
    for n in result.notes:
        console.print(f"[dim]• {n}[/dim]")


def render_identify(result, console: Console, crack=None) -> None:
    """Render the plain-language `identify` output (Feature 3)."""
    head = Table.grid(padding=(0, 2))
    head.add_column(style="bold cyan")
    head.add_column()
    head.add_row("source", result.source)
    head.add_row("length", f"{result.length} bytes")
    head.add_row("printable", "yes" if result.printable else "no (binary)")
    console.print(Panel(head, title="binexplain identify", title_align="left"))

    if result.file_type:
        console.print(
            f"[bold]file type[/bold] {result.file_type} [dim]({result.magic_detail})[/dim]"
        )
    if result.encodings_present:
        console.print("[bold]encodings present[/bold] " + ", ".join(result.encodings_present)
                      + " [dim](run `decode` to peel them)[/dim]")
    if result.hash_guesses:
        console.print("[bold]likely hash type[/bold]")
        for g in result.hash_guesses:
            bits = f", {g.bits}-bit" if g.bits else ""
            console.print(f"  [{_CONF_STYLE.get(g.confidence, 'white')}]{g.name}[/] "
                          f"[dim]({g.confidence}{bits}; {g.note})[/dim]")
        if len(result.hash_guesses) > 1:
            console.print("  [dim](length alone is ambiguous — these all share it)[/dim]")
    for n in result.notes:
        console.print(f"[dim]• {n}[/dim]")

    if crack is not None:
        if crack.plaintext is not None:
            console.print(Panel(Text(f"{crack.plaintext}", style="green bold"),
                                title=f"cracked ({crack.algorithm})", title_align="left"))
        elif crack.attempted:
            console.print(f"[yellow]crack: {crack.note}[/yellow]")
        else:
            console.print(f"[dim]crack skipped: {crack.note}[/dim]")


# --- trace (plain-language runtime behaviour) ------------------------------------------

_TRACE_CAT = {
    "exec": ("green bold", "⚡ ran command"),
    "flag_file": ("yellow bold", "🚩 flag/secret file"),
    "compare": ("magenta bold", "🔑 compare"),
    "env": ("yellow", "🌱 env var"),
    "network": ("cyan bold", "🌐 network"),
    "file": ("blue", "📄 file"),
    "input": ("white", "⌨ input"),
    "output": ("dim", "🖨 output"),
    "other": ("dim", "·"),
}


def _trace_cap_line(report: TraceReport) -> str:
    bits = []
    for tool, run in (("strace", report.strace), ("ltrace", report.ltrace)):
        if run is None or not run.available:
            bits.append(f"[red]✗ {tool}[/red]")
        elif run.attached:
            bits.append(f"[green]✓ {tool}[/green] [dim]({run.event_count} calls)[/dim]")
        else:
            bits.append(f"[yellow]~ {tool}[/yellow] [dim](no records)[/dim]")
    return "   ".join(bits)


def render_trace(report: TraceReport, console: Console, *, want_raw: bool = False) -> None:
    """Render the plain-language runtime trace. Everything shown is a RUNTIME FACT — what
    the binary actually did when we ran it; the category labels are our plain-language read."""
    console.print(Panel(_trace_cap_line(report),
                        title=f"runtime trace {_RUNTIME}", title_align="left"))

    # Lead with what matters for exploitation (deduped across both tracers).
    if report.highlights:
        lines = []
        for i, e in enumerate(report.highlights, 1):
            style, tag = _TRACE_CAT.get(e.category, _TRACE_CAT["other"])
            lines.append(f"[{style}]{i:>2}. [{tag}][/] {e.sentence}")
        console.print(Panel("\n".join(lines),
                            title="what it did — the lines that matter", title_align="left"))
    else:
        console.print("[dim]No stand-out exploitation signals (no file opens, compares, "
                      "command execution, or network seen).[/dim]")

    # The full merged timeline, in program order.
    if report.timeline:
        t = Table(show_header=True, header_style="bold", box=None, pad_edge=False)
        t.add_column("#", justify="right", style="dim")
        t.add_column("", style="dim")  # tool
        t.add_column("what happened")
        for i, e in enumerate(report.timeline, 1):
            style = _TRACE_CAT.get(e.category, _TRACE_CAT["other"])[0]
            t.add_row(str(i), e.tool, f"[{style}]{e.sentence}[/]")
        console.print(Panel(t, title=f"full timeline {_RUNTIME}", title_align="left"))

    if want_raw:
        for tool, run in (("strace", report.strace), ("ltrace", report.ltrace)):
            if run is not None and run.raw_lines:
                body = "\n".join(run.raw_lines[:400])
                console.print(Panel(body, title=f"raw {tool} ({len(run.raw_lines)} lines)",
                                    title_align="left", style="dim"))

    for note in report.notes:
        console.print(f"[dim]• {note}[/dim]")

    if not want_raw and (
        (report.strace and report.strace.raw_lines)
        or (report.ltrace and report.ltrace.raw_lines)
    ):
        console.print("[dim]• pass --raw to see the exact strace/ltrace lines.[/dim]")
