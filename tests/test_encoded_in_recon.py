"""Integration: encoded-content detection wired into recon (`analyze`) and explain.

A binary with an embedded base64 flag and a JWT should have both surfaced in the report's
``encoded_strings`` — the base64 one decoded inline, the JWT flagged as needing a key.
"""

from __future__ import annotations

import base64

import pytest

from core.explain import run_explain
from core.recon import run_recon

from .conftest import _compile, requires_engine, requires_gcc

_FLAG = "flag{encoded_in_the_binary}"
_B64 = base64.b64encode(_FLAG.encode()).decode()
_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWRtaW4ifQ.c2lnbmF0dXJlX3ZhbHVlX2hlcmU"

_ENC_C = f"""
#include <stdio.h>
const char *b64 = "{_B64}";
const char *jwt = "{_JWT}";
int main(void) {{ printf("%s %s\\n", b64, jwt); return 0; }}
"""


@pytest.fixture(scope="session")
def encoded_elf(tmp_path_factory):
    import shutil

    if shutil.which("gcc") is None:
        pytest.skip("gcc not available")
    tmp = tmp_path_factory.mktemp("encoded")
    out = _compile(tmp, "encoded", _ENC_C, ["-no-pie", "-w"])
    if out is None:
        pytest.skip("could not compile encoded fixture")
    return out


@requires_engine
@requires_gcc
def test_recon_surfaces_embedded_base64_flag(encoded_elf):
    report = run_recon(str(encoded_elf))
    encs = {f.encoding for f in report.encoded_strings}
    assert "base64" in encs
    b64 = next(f for f in report.encoded_strings if f.encoding == "base64")
    assert b64.decoded_preview == _FLAG
    assert b64.command and "binexplain decode" in b64.command
    assert b64.vaddr is not None  # evidence-specific: carries the address


@requires_engine
@requires_gcc
def test_recon_flags_embedded_jwt_as_needs_key(encoded_elf):
    report = run_recon(str(encoded_elf))
    jwt = next((f for f in report.encoded_strings if f.encoding == "JWT"), None)
    assert jwt is not None and jwt.needs_key is True
    assert jwt.command is None  # never a decode command for a keyed artifact


@requires_engine
@requires_gcc
def test_explain_surfaces_encoded_strings(encoded_elf):
    report = run_explain(str(encoded_elf))
    encs = {f.encoding for f in report.encoded_strings}
    assert "base64" in encs


@requires_engine
@requires_gcc
def test_recon_render_does_not_crash_with_encoded_strings(encoded_elf):
    from rich.console import Console

    from cli.render import render_report

    report = run_recon(str(encoded_elf))
    render_report(report, Console(file=open("/dev/null", "w"), force_terminal=False))
