"""Plain-language analyst track (Feature 2) — `explain` on a known binary.

Compiles a small program with a clear shape (a win() reachable only by hijack, a vuln()
with a format-string sink + unsafe copy, and a magic-constant gate) and asserts the
walkthrough names each behaviour in plain English, plus honest degradation on non-code.
"""

from __future__ import annotations

import dataclasses
import shutil

import pytest

from core.explain import run_explain

from .conftest import _compile, requires_engine, requires_gcc

_EXPLAIN_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
void win(void){ system("/bin/sh"); }
void vuln(void){ char buf[64]; char in[256]; scanf("%s", in); strcpy(buf, in); printf(in); }
int main(void){
    setvbuf(stdout, 0, 2, 0);
    int key = 0;
    puts("enter the key");
    scanf("%d", &key);
    if (key == 0xdeadbeef) puts("nice try");  /* a magic gate that does NOT call win() */
    vuln();
    return 0;
}
"""


@pytest.fixture(scope="module")
def explain_bin(tmp_path_factory):
    if shutil.which("gcc") is None:
        pytest.skip("gcc not available")
    tmp = tmp_path_factory.mktemp("explain")
    binp = _compile(tmp, "ex", _EXPLAIN_C, ["-fno-stack-protector", "-no-pie", "-w"])
    if binp is None:
        pytest.skip("could not compile explain fixture")
    return str(binp)


def _by_name(report, name):
    return next((f for f in report.functions if f.name == name), None)


@requires_engine
@requires_gcc
def test_explain_identifies_win_target(explain_bin):
    report = run_explain(explain_bin)
    win = _by_name(report, "win")
    assert win is not None
    assert win.is_win_target
    assert win.reachable_only_by_hijack  # nothing in a real sense "calls" it for the goal
    # it runs a shell
    assert any(c.kind == "exec" for c in win.calls)
    assert "system" in win.dangerous


@requires_engine
@requires_gcc
def test_explain_flags_format_string_sink_and_copy(explain_bin):
    report = run_explain(explain_bin)
    vuln = _by_name(report, "vuln")
    assert vuln is not None
    assert vuln.fmt_sinks, "printf(user_input) should be a format-string sink"
    assert "strcpy" in vuln.dangerous
    assert any(c.kind == "reader" for c in vuln.calls)  # scanf
    # xrefs in words: main calls vuln()
    assert "main" in vuln.callers


@requires_engine
@requires_gcc
def test_explain_surfaces_magic_constant(explain_bin):
    report = run_explain(explain_bin)
    main = _by_name(report, "main")
    assert main is not None
    values = {mc.value for f in report.functions for mc in f.magic_constants}
    assert 0xDEADBEEF in values, f"expected the 0xdeadbeef gate, saw {[hex(v) for v in values]}"


@requires_engine
@requires_gcc
def test_explain_overview_and_json(explain_bin):
    report = run_explain(explain_bin)
    assert report.overview  # a plain-English short version is always produced
    assert any("format-string" in line.lower() for line in report.overview)
    # JSON-clean like every other phase
    data = dataclasses.asdict(report)
    assert data["functions"] and data["path"] == explain_bin


@requires_engine
@requires_gcc
def test_explain_asm_is_opt_in(explain_bin):
    plain = run_explain(explain_bin, want_asm=False)
    withasm = run_explain(explain_bin, want_asm=True)
    assert all(not f.asm for f in plain.functions)  # hidden by default
    assert any(f.asm for f in withasm.functions)  # present on request


def test_explain_degrades_on_non_code(text_file):
    # A plain text file is not an ELF: explain must degrade with a note, never crash.
    report = run_explain(str(text_file))
    assert report.functions == []
    assert report.notes  # an explanation of why
