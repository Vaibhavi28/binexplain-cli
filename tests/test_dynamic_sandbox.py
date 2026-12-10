"""Sandboxed execution: facts in, facts out — clean exit, fault, timeout, output cap.

Needs gcc (to build tiny controlled targets) and a host that can execute them; skipped
cleanly otherwise. Targets are trivial and locally compiled, so running them is safe.
"""

from __future__ import annotations

import shutil

import pytest

from core.dynamic.sandbox import SandboxLimits, run_sandboxed

from .conftest import _compile, requires_gcc

_HELLO = r"""
#include <stdio.h>
int main(void){ printf("hello flag{demo}\n"); return 3; }
"""

_CRASH = r"""
int main(void){ *(volatile int*)0 = 1; return 0; }
"""

_SLEEPER = r"""
#include <unistd.h>
int main(void){ for(;;) pause(); return 0; }
"""

_ECHOER = r"""
#include <unistd.h>
#include <stdio.h>
int main(void){
    char b[64];
    ssize_t n = read(0, b, sizeof b - 1);
    if (n > 0) { b[n] = 0; printf("got:%s", b); }
    return 0;
}
"""

_SPEWER = r"""
#include <stdio.h>
int main(void){ for(long i=0;i<5000000L;i++) putchar('A'); return 0; }
"""


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    if shutil.which("gcc") is None:
        pytest.skip("gcc not available")
    tmp = tmp_path_factory.mktemp("sbx")
    out = {}
    for name, src in (
        ("hello", _HELLO),
        ("crash", _CRASH),
        ("sleeper", _SLEEPER),
        ("echoer", _ECHOER),
        ("spewer", _SPEWER),
    ):
        p = _compile(tmp, name, src, ["-w"])
        if p is None:
            pytest.skip(f"could not compile {name}")
        out[name] = str(p)
    return out


@requires_gcc
def test_clean_exit_captures_stdout_and_code(built):
    o = run_sandboxed([built["hello"]], limits=SandboxLimits(wall_timeout_s=3))
    assert o.exit_code == 3
    assert o.signal is None and not o.crashed and not o.timed_out
    assert "flag{demo}" in o.stdout


@requires_gcc
def test_fault_is_flagged_as_crash(built):
    o = run_sandboxed([built["crash"]], limits=SandboxLimits(wall_timeout_s=3))
    assert o.crashed is True
    assert o.signal_name == "SIGSEGV"
    assert o.exit_code is None


@requires_gcc
def test_timeout_is_killed_and_not_a_crash(built):
    o = run_sandboxed([built["sleeper"]], limits=SandboxLimits(wall_timeout_s=1))
    assert o.timed_out is True
    assert o.crashed is False  # killed by us, not a fault


@requires_gcc
def test_stdin_is_delivered(built):
    o = run_sandboxed(
        [built["echoer"]], stdin_data=b"PING", limits=SandboxLimits(wall_timeout_s=3)
    )
    assert "got:PING" in o.stdout
    assert o.stdin_len == 4


@requires_gcc
def test_output_is_capped(built):
    o = run_sandboxed([built["spewer"]], limits=SandboxLimits(wall_timeout_s=5, output_cap=4096))
    assert o.stdout_truncated is True
    assert len(o.stdout) <= 4096


@requires_gcc
def test_missing_target_does_not_raise():
    # A missing target must come back as an outcome, never an exception. Under the
    # setarch wrapper the failure surfaces as a non-zero exit + an error on stderr;
    # without it, as an OSError the sandbox turns into stderr text. Either way: no raise.
    o = run_sandboxed(["/nonexistent/path/xyzzy"], limits=SandboxLimits(wall_timeout_s=2))
    assert not o.crashed and not o.timed_out
    assert o.exit_code != 0  # 127 under setarch, or None if exec itself failed
    assert "o such file" in o.stderr or "failed to execute" in o.stderr
