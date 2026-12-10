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
