"""Ghidra headless backend — detection and log parsing (no Ghidra required).

The real ``analyzeHeadless`` run cannot be exercised on a box without a Ghidra install, so
we test the pieces that are testable: it degrades to None when Ghidra is absent, and it
recovers ``{addr: (name, code)}`` from the marker-delimited headless log our post-script
emits.
"""

from __future__ import annotations

import base64

from core.engines import ghidra
from core.engines.ghidra import MARKER

from .conftest import requires_gcc, requires_ghidra


def test_decompile_all_returns_none_without_ghidra(monkeypatch):
    monkeypatch.setattr(ghidra, "find_headless", lambda: None)
    assert ghidra.decompile_all("/bin/true") is None


def _record(addr: int, name: str, code: str) -> str:
    b64 = base64.b64encode(code.encode()).decode()
    return f"{MARKER} {addr:x} {name} {b64}"


def test_parse_recovers_functions_from_noisy_log():
    code_main = "undefined8 main(void)\n{\n  return 0;\n}\n"
    code_win = "void win(void)\n{\n  system(\"/bin/sh\");\n}\n"
    log = "\n".join([
        "INFO  Loading...",
        "WARN  something unrelated",
        _record(0x401196, "win", code_win),
        "INFO  more headless noise",
        _record(0x401229, "main", code_main),
        "INFO  done",
    ])
    parsed = ghidra._parse(log)
    assert parsed[0x401196] == ("win", code_win)
    assert parsed[0x401229] == ("main", code_main)


def test_parse_skips_malformed_records():
    log = "\n".join([
        f"{MARKER} notahex main {base64.b64encode(b'x').decode()}",
        f"{MARKER} 401196 win not*valid*base64!!",
        "no marker here",
    ])
    assert ghidra._parse(log) == {}


@requires_gcc
@requires_ghidra
def test_decompile_all_real_ghidra(vuln_elf):
    """End-to-end: drive the real analyzeHeadless + the bundled Java post-script.

    Skipped unless Ghidra is actually installed (CI without it), so it never flakes on a
    bare box; where Ghidra is present (the devcontainer bakes it in) it proves the whole
    pipeline — headless run, Java GhidraScript, marker log, parse — produces real C.
    """
    dump = ghidra.decompile_all(str(vuln_elf))
    assert dump, "expected pseudocode from a real Ghidra run"
    names = {name for name, _ in dump.values()}
    assert "main" in names
    assert "win" in names
    win_code = next(code for name, code in dump.values() if name == "win")
    assert "{" in win_code and "}" in win_code
    assert "system" in win_code
