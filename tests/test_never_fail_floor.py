"""The never-fail floor (CLAUDE.md principle 6).

On ANY input — garbage, a non-ELF file, a fully-hardened binary with no bug the tool can
chain — `run_solve` must still return a useful, honest result: never crash, never hang,
never return nothing. When it cannot auto-solve it names a blocker (the human next step),
and it never reports a solve it did not verify (principle 4).
"""

from __future__ import annotations

import shutil

import pytest

from core.exploit import Outcome, Target, run_solve
from core.exploit.autopwn import AutopwnOptions

from .conftest import requires_gcc, requires_gdb, requires_pwntools

_VALID = {o.value for o in Outcome}


def _assert_useful(sr):
    """A result that honours the floor: a real result object, a valid outcome, and either a
    verified flag or a human-readable next step (blocker / summary / evidence)."""
    assert sr is not None
    assert sr.result is not None
    res = sr.result
    assert res.outcome in _VALID, res.outcome
    # never a silent nothing: something tells the operator where they stand
    assert res.flag or res.blocker or res.summary, res
    # a claimed solve is only ever a verified one (principle 4)
    if res.outcome == Outcome.SOLVED.value:
        assert res.flag


@requires_gdb
@requires_pwntools
def test_floor_on_non_elf_text(text_file):
    sr = run_solve(str(text_file), Target.local(str(text_file)), AutopwnOptions())
    _assert_useful(sr)
    # garbage is not an executable archetype — the honest outcome is an unsolved/blocked read
    assert sr.result.outcome != Outcome.SOLVED.value


@requires_gdb
@requires_pwntools
def test_floor_on_tiny_garbage(tiny_garbage):
    sr = run_solve(str(tiny_garbage), Target.local(str(tiny_garbage)), AutopwnOptions())
    _assert_useful(sr)
    assert sr.result.outcome != Outcome.SOLVED.value


@requires_gcc
@requires_gdb
@requires_pwntools
def test_floor_on_fully_hardened_binary(hardened_elf):
    # Full RELRO + canary + PIE + FORTIFY, bounded strncpy — nothing the tool can chain.
    # It must still read the binary and report an honest blocker, not crash or fake a solve.
    sr = run_solve(str(hardened_elf), Target.local(str(hardened_elf)), AutopwnOptions())
    _assert_useful(sr)
    assert sr.result.outcome != Outcome.SOLVED.value


@requires_gcc
@requires_gdb
@requires_pwntools
def test_floor_scaffold_opt_in_emits_runnable_script(hardened_elf):
    # With --scaffold on an unsolved run, the floor is a runnable 'you drive' script.
    sr = run_solve(
        str(hardened_elf), Target.local(str(hardened_elf)), AutopwnOptions(scaffold=True)
    )
    _assert_useful(sr)
    assert sr.result.script  # a scaffold always carries a runnable script


@requires_gcc
@requires_gdb
@requires_pwntools
def test_floor_on_odd_reader_overflow(tmp_path):
    # A twisted but genuinely vulnerable shape: an odd buffer, an unusual reader, and a win
    # the name heuristic still catches. Whatever happens, the floor holds — and if it solves,
    # it is verified.
    if shutil.which("gcc") is None:
        pytest.skip("gcc not available")
    src = (
        "#include <stdio.h>\n#include <stdlib.h>\n#include <unistd.h>\n"
        "void give_flag(void){ system(\"/bin/cat flag.txt\"); }\n"
        "void vuln(void){ char b[83]; read(0, b, 300); }\n"
        "int main(void){ setvbuf(stdout,0,2,0); vuln(); return 0; }\n"
    )
    srcf = tmp_path / "odd.c"
    srcf.write_text(src)
    import subprocess

    out = tmp_path / "odd"
    proc = subprocess.run(
        ["gcc", str(srcf), "-o", str(out), "-fno-stack-protector", "-no-pie", "-w"],
        capture_output=True, timeout=60, check=False,
    )
    if proc.returncode != 0:
        pytest.skip("could not compile odd fixture")
    sentinel = "flag{BX_floor_odd_reader}"
    (tmp_path / "flag.txt").write_text(sentinel + "\n")
    target = Target.local(str(out), cwd=str(tmp_path), env={"FLAG": sentinel})
    sr = run_solve(str(out), target, AutopwnOptions(flag_cmd="cat flag.txt"))
    _assert_useful(sr)
    if sr.result.outcome == Outcome.SOLVED.value:
        assert sr.result.flag == sentinel
