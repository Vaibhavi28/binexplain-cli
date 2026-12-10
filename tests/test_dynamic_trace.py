"""Crash tracing under gdb: control-flow hijack vs data fault vs clean exit.

Needs gcc + gdb; skipped cleanly otherwise. The overflow target is locally compiled and
only ever runs with input we supply, so executing it is safe.
"""

from __future__ import annotations

import shutil

import pytest

from core.dynamic.trace import trace_crash

from .conftest import _compile, requires_gcc, requires_gdb

# read() into a 16-byte buffer, no canary, no PIE: a clean, deterministic overflow where
# a long enough input overwrites the saved return address.
_OVERFLOW = r"""
#include <unistd.h>
#include <stdio.h>
void vuln(void){ char b[16]; read(0, b, 200); }
int main(void){ setvbuf(stdout,0,2,0); vuln(); puts("done"); return 0; }
"""

_NULLWRITE = r"""
int main(void){ *(volatile int*)0 = 1; return 0; }
"""


@pytest.fixture(scope="module")
def overflow_bin(tmp_path_factory):
    if shutil.which("gcc") is None:
        pytest.skip("gcc not available")
    tmp = tmp_path_factory.mktemp("trace")
    p = _compile(tmp, "overflow", _OVERFLOW, ["-fno-stack-protector", "-no-pie", "-w"])
    if p is None:
        pytest.skip("could not compile overflow fixture")
    return str(p)


@pytest.fixture(scope="module")
def nullwrite_bin(tmp_path_factory):
    if shutil.which("gcc") is None:
        pytest.skip("gcc not available")
    tmp = tmp_path_factory.mktemp("trace")
    p = _compile(tmp, "nullwrite", _NULLWRITE, ["-w"])
    if p is None:
        pytest.skip("could not compile nullwrite fixture")
    return str(p)


@requires_gcc
@requires_gdb
def test_control_hijack_detected(overflow_bin):
    # 24 bytes of padding then a distinctive return address -> ret jumps there.
    payload = b"A" * 24 + (0xDEADBEEF).to_bytes(8, "little")
    ct = trace_crash(overflow_bin, stdin_data=payload)
    assert ct is not None
    assert ct.signal_name == "SIGSEGV"
    assert ct.fault_pc == 0xDEADBEEF
    assert ct.control_hijack is True


@requires_gcc
@requires_gdb
def test_clean_exit_returns_none(overflow_bin):
    assert trace_crash(overflow_bin, stdin_data=b"hi\n") is None


@requires_gcc
@requires_gdb
def test_data_fault_is_not_control_hijack(nullwrite_bin):
    ct = trace_crash(nullwrite_bin, stdin_data=b"")
    assert ct is not None
    assert ct.signal_name == "SIGSEGV"
    assert ct.control_hijack is False  # faulting instruction is a store, not the PC
    assert ct.disasm_at_pc  # we captured the faulting instruction text
