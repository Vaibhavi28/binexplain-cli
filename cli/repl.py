"""Interactive REPL shell: a thin wrapper over core.repl (Feature 4).

Loads the binary once, then reads commands and renders each :class:`ReplResult`. Ghost-text
comes from :func:`core.repl.suggest_next`: with prompt_toolkit it shows as greyed inline
auto-suggestion (accept with → / End); without it, we degrade to a printed ``[hint]`` line
before a plain ``input()`` prompt. The dispatch/suggestion logic is all in core and tested
there; this file only does terminal I/O.
"""

from __future__ import annotations

import sys

from rich.console import Console

from core.repl import ReplSession, dispatch, suggest_next

_BANNER = "binexplain repl — type 'help', 'quit' to leave. Greyed text is the suggested next step."


def _render(result, console: Console) -> None:
    if result.error:
        console.print(f"[red]{result.error}[/red]")
    for line in result.lines:
        console.print(line)


def _prompt_toolkit_available() -> bool:
    try:
        import prompt_toolkit  # noqa: F401

        return True
    except Exception:
        return False


def run_repl(path: str, console: Console, *, fire: bool = True) -> None:
    """Start the interactive session on ``path``. Picks the richest input backend available."""
    session = ReplSession(path=path, fire=fire)
    console.print(f"[bold]{_BANNER}[/bold]")
    console.print(f"[dim]loaded {path} (analysis is cached across commands)[/dim]\n")

    # prompt_toolkit needs a real terminal; with piped/redirected stdin fall back to plain
    # input() so scripted use (and tests) still work.
    interactive = sys.stdin.isatty() and sys.stdout.isatty()
    if interactive and _prompt_toolkit_available():
        try:
            _run_prompt_toolkit(session, console)
            return
        except Exception as exc:  # any terminal-backend failure degrades, never crashes
            console.print(f"[dim](rich prompt unavailable: {exc}; using plain input)[/dim]")
    _run_plain(session, console)


def _run_plain(session: ReplSession, console: Console) -> None:
    """Fallback loop: print the suggestion as a hint, read with input()."""
    while True:
        hint = suggest_next(session)
        if hint is not None:
            console.print(f"[dim][hint] try '{hint[0]}' — {hint[1]}[/dim]")
        try:
            line = input("binexplain> ")
        except (EOFError, KeyboardInterrupt):
            console.print("\nbye")
            return
        result = dispatch(session, line)
        _render(result, console)
        if result.exit:
            return


def _run_prompt_toolkit(session: ReplSession, console: Console) -> None:
    from prompt_toolkit import PromptSession
    from prompt_toolkit.auto_suggest import AutoSuggest, Suggestion
    from prompt_toolkit.completion import WordCompleter

    commands = ["recon", "classify", "explain", "decode", "identify", "solve", "help", "quit"]

    class _NextCommandSuggest(AutoSuggest):
        """Greyed inline ghost-text: the suggested next command, or a prefix completion."""

        def get_suggestion(self, buffer, document):
            text = document.text_before_cursor
            nxt = suggest_next(session)
            if not text.strip():
                return Suggestion(nxt[0]) if nxt else None
            for c in commands:  # complete a partially-typed command
                if c.startswith(text) and c != text:
                    return Suggestion(c[len(text):])
            return None

    pt = PromptSession(
        auto_suggest=_NextCommandSuggest(),
        completer=WordCompleter(commands, ignore_case=True),
    )
    while True:
        hint = suggest_next(session)
        if hint is not None:
            console.print(f"[dim]↳ suggestion: {hint[0]} — {hint[1]}[/dim]")
        try:
            line = pt.prompt("binexplain> ")
        except (EOFError, KeyboardInterrupt):
            console.print("bye")
            return
        result = dispatch(session, line)
        _render(result, console)
        if result.exit:
            return
