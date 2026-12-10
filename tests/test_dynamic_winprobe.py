"""Win-function probing: ranking heuristic (pure) + live redirect capture (gdb).

The scoring/enumeration tests are pure and run everywhere. The redirect tests compile a
tiny target with a known flag-printing function and a known crasher, and need gcc + gdb.
"""

from __future__ import annotations

import shutil

import pytest

from core.dynamic.winprobe import enumerate_functions, probe_win_functions, score_function
from core.recon import run_recon
from core.recon.models import ReconReport, Symbol

from .conftest import _compile, requires_gcc, requires_gdb

_WINBIN = r"""
#include <stdio.h>
void leak_flag(void){ puts("flag{dynamic_probe_works}"); fflush(stdout); }
void boring(void){ volatile int x=42; (void)x; }
void crasher(void){ *(volatile int*)0 = 1; }
void vuln(void){ char b[16]; (void)fgets(b,8,stdin); }
int main(void){ setvbuf(stdout,0,2,0); vuln(); return 0; }
"""


# --- pure: scoring + enumeration ------------------------------------------------


def test_score_prefers_flag_printers():
    flag_score, reasons = score_function("print_flag", is_win_candidate=True)
    win_score, _ = score_function("backdoor", is_win_candidate=True)
    plain_score, _ = score_function("helper", is_win_candidate=False)
    assert flag_score > win_score > plain_score
    assert reasons  # the reasons that fired are recorded


def test_enumerate_drops_runtime_and_main_and_ranks():
    report = ReconReport()
    report.symbols = [
        Symbol(name="_start", vaddr=0x1000, type="FUNC"),
        Symbol(name="__libc_csu_init", vaddr=0x1010, type="FUNC"),
        Symbol(name="main", vaddr=0x1100, type="FUNC"),
        Symbol(name="helper", vaddr=0x1200, type="FUNC"),
        Symbol(name="print_flag", vaddr=0x1300, type="FUNC"),
        Symbol(name="puts", vaddr=0x900, type="FUNC", is_imported=True),
    ]
    report.win_candidates = [Symbol(name="print_flag", vaddr=0x1300, type="FUNC")]
    out = enumerate_functions(report)
    names = [p.name for p in out]
    assert names[0] == "print_flag"  # highest leak score, ranked first
    assert "helper" in names
    for dropped in ("_start", "__libc_csu_init", "main", "puts"):
        assert dropped not in names


# --- live: redirect + capture ---------------------------------------------------


@pytest.fixture(scope="module")
def winbin(tmp_path_factory):
    if shutil.which("gcc") is None:
        pytest.skip("gcc not available")
    tmp = tmp_path_factory.mktemp("winprobe")
    p = _compile(tmp, "winbin", _WINBIN, ["-fno-stack-protector", "-no-pie", "-w"])
    if p is None:
        pytest.skip("could not compile winbin fixture")
    return str(p)


@requires_gcc
@requires_gdb
def test_redirect_captures_flag_and_flags_crash(winbin):
    report = run_recon(winbin)
    probes = probe_win_functions(winbin, report, max_probes=10)
    by_name = {p.name: p for p in probes}

    assert "leak_flag" in by_name
    leak = by_name["leak_flag"]
    assert leak.probed and not leak.crashed
    assert "flag{dynamic_probe_works}" in leak.captured
    assert leak.prints_flag is True
    # leak_flag outranks the generic/crasher functions.
    assert probes[0].name == "leak_flag"

    assert by_name["crasher"].probed is True
    assert by_name["crasher"].crashed is True
    assert by_name["crasher"].prints_flag is False


@pytest.fixture(scope="module")
def winbin_pie(tmp_path_factory):
    if shutil.which("gcc") is None:
        pytest.skip("gcc not available")
    tmp = tmp_path_factory.mktemp("winprobe_pie")
    p = _compile(tmp, "winbin_pie", _WINBIN, ["-fstack-protector", "-pie", "-fPIE", "-w"])
    if p is None:
        pytest.skip("could not compile PIE winbin fixture")
    return str(p)


@requires_gcc
@requires_gdb
def test_redirect_works_under_pie(winbin_pie):
    # Regression: a PIE link-time vaddr is unmapped at runtime, so the redirect must
    # target the symbol NAME (gdb relocates it), not the raw address.
    report = run_recon(winbin_pie)
    assert report.file.pie is True
    probes = probe_win_functions(winbin_pie, report, max_probes=10)
    leak = next(p for p in probes if p.name == "leak_flag")
    assert leak.probed and not leak.crashed
    assert leak.prints_flag is True
    assert "flag{dynamic_probe_works}" in leak.captured


@requires_gcc
@requires_gdb
def test_no_false_flag_on_boring_function(winbin):
    report = run_recon(winbin)
    probes = probe_win_functions(winbin, report, max_probes=10)
    boring = next(p for p in probes if p.name == "boring")
    assert boring.probed and not boring.crashed
    assert boring.prints_flag is False
    assert boring.captured == ""
