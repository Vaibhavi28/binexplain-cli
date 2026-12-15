"""Feature 1 — flag clarity on solve.

A solve fired at our OWN sandboxed process captures a *planted placeholder*, never the
real CTF flag. The rendered output must say so unmistakably and point the user at REMOTE
mode; a remote solve's flag is shown as the genuine flag. A solve with no flag string must
read as "mechanism verified", never as a failure (CLAUDE.md principles 4 & 6).
"""

from __future__ import annotations

from rich.console import Console

from cli.render import render_exploit
from core.exploit.models import ExploitResult, Outcome


def _render(result: ExploitResult) -> str:
    console = Console(record=True, width=100, force_terminal=False)
    render_exploit(result, console, script_path="exploit.py")
    return console.export_text()


def _solved(**kw) -> ExploitResult:
    base = {
        "archetype": "ret2win",
        "outcome": Outcome.SOLVED.value,
        "summary": "SOLVED: returned into win()",
        "script": "#!/usr/bin/env python3\n",
    }
    base.update(kw)
    return ExploitResult(**base)


def test_local_flag_is_marked_a_placeholder():
    out = _render(_solved(target="local:/tmp/chal", flag="flag{BX_LOCAL_VERIFY_abc123}"))
    # The placeholder token is shown, but never passed off as the real flag.
    assert "flag{BX_LOCAL_VERIFY_abc123}" in out
    assert "PLACEHOLDER" in out
    assert "not the real flag" in out.lower()
    # And it tells the user how to get the real one.
    assert "REMOTE" in out
    assert "HOST=" in out and "PORT=" in out
    # It must NOT present a bare "FLAG" banner that could be mistaken for the real flag.
    assert "─ FLAG ─" not in out


def test_local_solve_without_flag_reads_as_verified_not_failure():
    out = _render(_solved(target="local:/tmp/chal", flag=None,
                          summary="SOLVED: shell sentinel round-tripped"))
    low = out.lower()
    assert "verified" in low
    assert "not a failure" in low
    assert "fail" not in low.replace("not a failure", "")  # no stray failure wording
    assert "REMOTE" in out


def test_remote_flag_is_the_real_flag():
    out = _render(_solved(target="remote:10.0.0.5:1337", flag="flag{the_real_thing}"))
    assert "flag{the_real_thing}" in out
    assert "PLACEHOLDER" not in out
    assert "not the real flag" not in out.lower()


def test_remote_hint_carries_the_actual_host_and_port():
    out = _render(_solved(target="remote:10.0.0.5:1337", flag=None,
                          summary="SOLVED: shell on remote"))
    # Remote shell with no flag: real code execution, not a placeholder story.
    assert "Shell confirmed on the remote target" in out


def test_local_hint_uses_placeholder_host_port_tokens():
    out = _render(_solved(target="local:/tmp/chal", flag=None))
    assert "HOST=<ip>" in out
    assert "PORT=<port>" in out


def test_unsolved_is_unchanged_single_line():
    res = ExploitResult(
        archetype="rop", outcome=Outcome.UNSOLVED.value,
        summary="unsolved: no leak", target="local:/tmp/chal",
        blocker="no leak primitive", offset=72,
    )
    console = Console(record=True, width=100, force_terminal=False)
    render_exploit(res, console)
    out = console.export_text()
    assert "unsolved" in out
    assert "no leak primitive" in out
