"""BinExplain CLI entry point.

The `analyze` command runs Phase 0 static recon (core.recon) and renders dense facts —
a human view, or `--json` for tooling. Heavy imports are function-local so `version`
stays instant and importing this module never pulls in the analysis engines.
"""

from __future__ import annotations

import dataclasses
from pathlib import Path

import typer
from rich.console import Console

app = typer.Typer(
    add_completion=True,
    help="Fast CTF binary-exploitation analysis workbench.",
    no_args_is_help=True,
)
console = Console()


@app.command()
def analyze(
    binary: Path = typer.Argument(
        ..., exists=True, readable=True, help="Path to the target binary."
    ),
    as_json: bool = typer.Option(
        False, "--json", help="Emit structured JSON instead of a human view."
    ),
    gadgets: bool = typer.Option(
        False, "--gadgets", "-G", help="Enumerate ALL ROP gadgets (slower; off by default)."
    ),
    disasm: bool = typer.Option(
        True, "--disasm/--no-disasm", help="Auto-disassemble input-reader call sites."
    ),
) -> None:
    """Run static recon on a binary: facts about format, protections, imports,
    strings, symbols, sections, ROP gadgets, and input-reader call sites.
    Deterministic and instant."""
    from core.recon import ReconOptions, run_recon

    report = run_recon(str(binary), ReconOptions(full_gadgets=gadgets, disasm=disasm))

    if as_json:
        console.print_json(data=dataclasses.asdict(report))
    else:
        from cli.render import render_report

        render_report(report, console)


@app.command()
def version() -> None:
    """Print the version."""
    console.print("binexplain 0.0.1")


if __name__ == "__main__":
    app()
