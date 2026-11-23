"""BinExplain CLI entry point.

Phase 0 stub. The `analyze` command is where the recon engine will hang off of.
Right now it only proves the plumbing works end to end: `binexplain analyze ./chal`
runs, resolves the path, and prints a placeholder. Real recon lands in core/recon/.
"""

from __future__ import annotations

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
    binary: Path = typer.Argument(..., exists=True, readable=True, help="Path to the target binary."),
    as_json: bool = typer.Option(False, "--json", help="Emit structured JSON instead of a human view."),
) -> None:
    """Run static recon on a binary (Phase 0: not yet implemented)."""
    # TODO(phase-0): call core.recon on `binary` and render facts (checksec,
    # imports, strings, symbols, gadgets). Keep it deterministic and instant.
    if as_json:
        console.print_json(data={"binary": str(binary), "status": "not_implemented"})
    else:
        console.print(f"[bold]{binary}[/bold]: recon engine not implemented yet (Phase 0).")


@app.command()
def version() -> None:
    """Print the version."""
    console.print("binexplain 0.0.1")


if __name__ == "__main__":
    app()
