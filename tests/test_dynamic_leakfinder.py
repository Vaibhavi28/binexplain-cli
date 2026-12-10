"""Symbolic leak-finder: graceful statuses always, concrete reach when angr is present.

The status-contract tests run everywhere (they do not need angr). The reachability test
needs gcc + angr and compiles a target gated behind a 4-byte stdin prefix.
"""

from __future__ import annotations

import shutil

import pytest

from core.dynamic.leakfinder import find_leak

from .conftest import _compile, requires_angr, requires_gcc

# win() is reached only when stdin begins with "OPEN" — a clean reachability gate.
_REACH = r"""
#include <stdio.h>
#include <string.h>
void win(void){ puts("flag{reached}"); }
int main(void){
    char b[32];
    if(!fgets(b,sizeof b,stdin)) return 0;
    if(strncmp(b,"OPEN",4)==0) win(); else puts("nope");
    return 0;
}
"""


def test_empty_targets_is_skipped():
    f = find_leak("/bin/ls", [], timeout_s=1)
    assert f.status == "skipped"
    assert f.detail  # explains why


@pytest.fixture(scope="module")
def reach_bin(tmp_path_factory):
    if shutil.which("gcc") is None:
        pytest.skip("gcc not available")
    tmp = tmp_path_factory.mktemp("leak")
    p = _compile(tmp, "reach", _REACH, ["-fno-stack-protector", "-no-pie", "-w"])
    if p is None:
        pytest.skip("could not compile reach fixture")
    return str(p)


def _win_addr(path: str) -> int:
    from core.recon import run_recon

    report = run_recon(path)
    for s in report.symbols:
        if s.name == "win" and s.vaddr is not None:
            return s.vaddr
    pytest.skip("could not locate win() symbol")


@requires_gcc
@requires_angr
def test_finds_reaching_input(reach_bin):
    addr = _win_addr(reach_bin)
    f = find_leak(reach_bin, [(addr, "win")], timeout_s=60)
    assert f.status == "found"
    assert f.target_name == "win"
    assert f.stdin_hex is not None
    # The recovered stdin really does start with the required gate.
    assert bytes.fromhex(f.stdin_hex).startswith(b"OPEN")


@requires_gcc
@requires_angr
def test_zero_budget_times_out_deterministically(reach_bin):
    addr = _win_addr(reach_bin)
    f = find_leak(reach_bin, [(addr, "win")], timeout_s=0.0)
    assert f.status == "timeout"


@requires_gcc
@requires_angr
def test_unmapped_target_is_reported(reach_bin):
    f = find_leak(reach_bin, [(0xDEAD0000, "ghost")], timeout_s=5)
    assert f.status == "error"
    assert "mapped" in (f.detail or "")
