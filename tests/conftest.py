"""Shared pytest fixtures.

Real ELF fixtures come two ways (plan decision: BOTH):
* compiled on the fly with ``gcc`` (known, controlled protections) — skipped if gcc
  is missing;
* committed prebuilt ELFs under ``tests/fixtures/`` for a gcc-free CI path.

Engine-dependent tests are skipped cleanly when no rizin backend is installed.
"""

from __future__ import annotations

import importlib.util
import shutil
import subprocess
from pathlib import Path

import pytest

from core.engines import ghidra as _ghidra
from core.engines.base import probe_engines

FIXTURE_DIR = Path(__file__).parent / "fixtures"

requires_engine = pytest.mark.skipif(
    not probe_engines().any_available,
    reason="no rizin backend (rizin / rz-bin / rzpipe) available",
)
requires_gcc = pytest.mark.skipif(shutil.which("gcc") is None, reason="gcc not available")
requires_ghidra = pytest.mark.skipif(
    not _ghidra.available(),
    reason="Ghidra headless (analyzeHeadless) not on PATH / $GHIDRA_INSTALL_DIR",
)
requires_gdb = pytest.mark.skipif(shutil.which("gdb") is None, reason="gdb not available")
requires_angr = pytest.mark.skipif(
    importlib.util.find_spec("angr") is None, reason="angr not installed"
)
requires_pwntools = pytest.mark.skipif(
    importlib.util.find_spec("pwn") is None, reason="pwntools not installed"
)

# A deliberately vulnerable program: unbounded strcpy() of scanf("%s") input into a
# small buffer, plus a win() that pops a shell. The canonical ret2win teaching shape.
# (gets() was removed from glibc >= 2.34, so we use strcpy/scanf instead.)
_VULN_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
void win(void) { system("/bin/sh"); }
void vuln(void) { char buf[64]; char in[256]; scanf("%s", in); strcpy(buf, in); puts(buf); }
int main(void) { setvbuf(stdout, 0, 2, 0); vuln(); return 0; }
"""

_HARDENED_C = r"""
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
    char buf[64];
    if (argc > 1) { strncpy(buf, argv[1], sizeof(buf) - 1); buf[63] = 0; printf("%s\n", buf); }
    return 0;
}
"""


def _compile(tmp: Path, name: str, source: str, flags: list[str]) -> Path | None:
    src = tmp / f"{name}.c"
    out = tmp / name
    src.write_text(source)
    proc = subprocess.run(
        ["gcc", str(src), "-o", str(out), *flags],
        capture_output=True,
        timeout=60,
        check=False,
    )
    if proc.returncode != 0 or not out.exists():
        return None
    return out


@pytest.fixture(scope="session")
def vuln_elf(tmp_path_factory) -> Path:
    if shutil.which("gcc") is None:
        pytest.skip("gcc not available")
    tmp = tmp_path_factory.mktemp("vuln")
    out = _compile(
        tmp,
        "vuln",
        _VULN_C,
        ["-fno-stack-protector", "-no-pie", "-w", "-z", "execstack"],
    )
    if out is None:
        pytest.skip("could not compile vulnerable fixture")
    return out


@pytest.fixture(scope="session")
def hardened_elf(tmp_path_factory) -> Path:
    if shutil.which("gcc") is None:
        pytest.skip("gcc not available")
    tmp = tmp_path_factory.mktemp("hardened")
    out = _compile(
        tmp,
        "hardened",
        _HARDENED_C,
        ["-fstack-protector-all", "-pie", "-fPIE", "-Wl,-z,relro,-z,now",
         "-D_FORTIFY_SOURCE=2", "-O2", "-w"],
    )
    if out is None:
        pytest.skip("could not compile hardened fixture")
    return out


@pytest.fixture(scope="session")
def prebuilt_vuln() -> Path:
    """Committed prebuilt ret2win ELF — exercises the real path without gcc."""
    p = FIXTURE_DIR / "ret2win_x64"
    if not p.exists():
        pytest.skip("prebuilt fixture tests/fixtures/ret2win_x64 missing")
    return p


@pytest.fixture
def text_file(tmp_path) -> Path:
    p = tmp_path / "notes.txt"
    p.write_text("just some plain text, definitely not an ELF\n")
    return p


@pytest.fixture
def tiny_garbage(tmp_path) -> Path:
    p = tmp_path / "tiny"
    p.write_bytes(b"\x7fELF placeholder")
    return p
