"""The Phase 3 orchestrator: total, JSON-clean, and wiring the pieces together.

The no-capability contract (always valid report, JSON-serializable) runs everywhere.
The integrated run compiles a ret2win-shaped target and needs gcc + gdb.
"""

from __future__ import annotations

import dataclasses
import json
import shutil

import pytest

from core.dynamic import DynamicOptions, DynamicReport, run_dynamic
from core.recon import run_recon
from core.recon.models import ReconReport

from .conftest import _compile, requires_gcc, requires_gdb

# A classic shape: a leak_flag() the program never calls, plus an overflow in vuln().
_TARGET = r"""
#include <stdio.h>
#include <unistd.h>
void leak_flag(void){ puts("flag{win}"); fflush(stdout); }
void vuln(void){ char b[16]; read(0, b, 200); }
int main(void){ setvbuf(stdout,0,2,0); vuln(); return 0; }
"""


def test_report_is_total_and_json_clean_on_bad_path():
    # A non-existent target must still yield a valid, serializable report.
    report = ReconReport()
    dr = run_dynamic("/nonexistent/binary/zzz", report, DynamicOptions(probe=False))
    assert isinstance(dr, DynamicReport)
    assert dr.ran is True  # we attempted a run; the outcome records the failure
    json.dumps(dataclasses.asdict(dr))  # must not raise


@pytest.fixture(scope="module")
def target_bin(tmp_path_factory):
    if shutil.which("gcc") is None:
        pytest.skip("gcc not available")
    tmp = tmp_path_factory.mktemp("dynrun")
    p = _compile(tmp, "target", _TARGET, ["-fno-stack-protector", "-no-pie", "-w"])
    if p is None:
        pytest.skip("could not compile target fixture")
    return str(p)


@requires_gcc
@requires_gdb
def test_baseline_crash_is_traced(target_bin):
    report = run_recon(target_bin)
    # 24 bytes padding + a distinctive return address -> control-flow hijack.
    payload = b"A" * 24 + (0xCAFEBABE).to_bytes(8, "little")
    dr = run_dynamic(
        target_bin, report, DynamicOptions(probe=False, stdin_data=payload)
    )
    assert dr.baseline is not None and dr.baseline.crashed
    assert dr.crash is not None
    assert dr.crash.control_hijack is True
    assert dr.crash.fault_pc == 0xCAFEBABE


@requires_gcc
@requires_gdb
def test_probe_finds_uncalled_win(target_bin):
    report = run_recon(target_bin)
    dr = run_dynamic(target_bin, report, DynamicOptions(probe=True))
    winners = [p for p in dr.win_probes if p.prints_flag]
    assert winners, "redirect probing should find the flag-printing function"
    assert winners[0].name == "leak_flag"
    assert "flag{win}" in winners[0].captured
