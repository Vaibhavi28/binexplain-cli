"""Auto-disasm of input-reader call sites.

Pure tests drive ``find_reader_call_sites`` with a fake engine (canned rizin op dicts
in, dataclasses out) — deterministic and fast, no binary required. Engine-backed tests
run against a real compiled ELF and are skipped without rzpipe (the rz-bin fallback
cannot analyze).
"""

from __future__ import annotations

import pytest

from core.engines.base import probe_engines
from core.recon import ReconOptions, run_recon
from core.recon.disasm import find_reader_call_sites
from core.recon.imports import classify_imports

from .conftest import requires_gcc

# --- pure tests: a fake engine standing in for rizin ---------------------------

# ops as rizin's pdfj emits them: a window inside a vuln() that scanf()s into a buffer.
_VULN_OPS = [
    {"offset": 0x4011E9, "disasm": "lea rax, [0x40200c]"},
    {"offset": 0x4011F0, "disasm": "mov rdi, rax"},
    {"offset": 0x4011F3, "disasm": "mov eax, 0"},
    {"offset": 0x4011F8, "disasm": "call sym.imp.__isoc99_scanf"},
    {"offset": 0x4011FD, "disasm": "lea rdx, [var_148h]"},
    {"offset": 0x401204, "disasm": "lea rax, [var_48h]"},
    {"offset": 0x401208, "disasm": "mov rsi, rdx"},
]


class FakeEngine:
    name = "rzpipe"

    def __init__(self, *, analyzable=True, plt_to_callers=None, ops=None, fname="sym.vuln"):
        self._analyzable = analyzable
        self._callers = plt_to_callers or {}
        self._ops = ops if ops is not None else _VULN_OPS
        self._fname = fname

    def analyze(self) -> bool:
        return self._analyzable

    def xrefs_to(self, addr):
        return list(self._callers.get(addr, []))

    def function_info(self, addr):
        return {"name": self._fname, "offset": 0x4011A6, "size": 82}

    def function_disasm(self, addr):
        return list(self._ops)


def test_find_reader_call_site_with_window():
    imports = classify_imports(
        [
            {"name": "__isoc99_scanf", "plt": 0x4010C0, "type": "FUNC"},
            {"name": "system", "plt": 0x4010D0, "type": "FUNC"},  # not a reader
        ]
    )
    eng = FakeEngine(plt_to_callers={0x4010C0: [0x4011F8]})
    sites, searched = find_reader_call_sites(eng, imports)
    assert searched is True
    assert len(sites) == 1
    s = sites[0]
    assert s.reader == "__isoc99_scanf"
    assert s.category == "overflow"
    assert s.call_vaddr == 0x4011F8
    assert s.func_name == "sym.vuln"
    # window brackets the call and marks exactly the reader instruction
    marked = [d for d in s.disasm if d.is_reader_call]
    assert len(marked) == 1
    assert marked[0].vaddr == 0x4011F8
    assert "scanf" in marked[0].text
    # context before the call is present (the buffer-loading lea)
    assert any("rax" in d.text for d in s.disasm)


def test_non_reader_imports_are_ignored():
    imports = classify_imports(
        [
            {"name": "system", "plt": 0x4010D0, "type": "FUNC"},
            {"name": "printf", "plt": 0x4010E0, "type": "FUNC"},
        ]
    )
    eng = FakeEngine(plt_to_callers={0x4010D0: [0x401100], 0x4010E0: [0x401120]})
    sites, searched = find_reader_call_sites(eng, imports)
    assert searched is True
    assert sites == []


def test_reader_without_plt_is_skipped():
    # an import with no resolved call target cannot be a concrete call site
    imports = classify_imports([{"name": "gets", "type": "FUNC"}])  # no plt
    eng = FakeEngine(plt_to_callers={})
    sites, searched = find_reader_call_sites(eng, imports)
    assert searched is True
    assert sites == []


def test_rzbin_fallback_cannot_disasm():
    eng = FakeEngine()
    eng.name = "rz-bin"
    imports = classify_imports([{"name": "gets", "plt": 0x4010C0}])
    sites, searched = find_reader_call_sites(eng, imports)
    assert searched is False
    assert sites == []


def test_analysis_failure_degrades():
    eng = FakeEngine(analyzable=False, plt_to_callers={0x4010C0: [0x4011F8]})
    imports = classify_imports([{"name": "gets", "plt": 0x4010C0}])
    sites, searched = find_reader_call_sites(eng, imports)
    assert searched is False
    assert sites == []


# --- engine-backed tests: real ELF, need rzpipe --------------------------------

_needs_rzpipe = pytest.mark.skipif(
    not probe_engines().rzpipe, reason="auto-disasm needs rzpipe (analysis)"
)


@requires_gcc
@_needs_rzpipe
def test_disasm_on_real_binary(vuln_elf):
    r = run_recon(str(vuln_elf))
    assert r.disasm_searched is True
    assert r.reader_call_sites, "the scanf() call site should be found"
    site = r.reader_call_sites[0]
    assert isinstance(site.call_vaddr, int) and site.call_vaddr > 0
    assert site.disasm, "a disassembly window should accompany the call site"
    assert any(d.is_reader_call for d in site.disasm)


@requires_gcc
@_needs_rzpipe
def test_disasm_size_gate_skips_large(vuln_elf):
    # force the size gate below the fixture size: disasm must be skipped with a note
    r = run_recon(str(vuln_elf), ReconOptions(disasm_max_bytes=16))
    assert r.disasm_searched is False
    assert not r.reader_call_sites
    assert any("auto-disasm skipped" in n for n in r.notes)


@requires_gcc
@_needs_rzpipe
def test_no_disasm_option(vuln_elf):
    r = run_recon(str(vuln_elf), ReconOptions(disasm=False))
    assert r.disasm_searched is False
    assert not r.reader_call_sites
