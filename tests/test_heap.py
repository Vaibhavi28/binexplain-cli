"""Heap bug detection + exploitation assist (Phase 3, assist-only).

Two layers:
* pure-unit tests drive ``_analyze_function`` with hand-crafted disassembly, so the
  dataflow logic is pinned deterministically with NO compilation or engine (gcc-free CI);
* integration tests compile the labelled heap corpus and run the real ``analyze_heap`` /
  the detection benchmark end to end (skipped cleanly without gcc / a rizin backend).

The contract under test is the honest one: heap is ALWAYS assist-only, findings are
hypotheses with concrete addresses, and the never-fail floor holds on any input.
"""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path

import pytest

from core.heap import HeapOptions, analyze_heap
from core.heap.allocator import _parse_glibc, model_for
from core.heap.detect import _analyze_function
from core.heap.explain import enrich, rank_bugs
from core.heap.models import (
    BUG_DANGLING_POINTER,
    BUG_DOUBLE_FREE,
    BUG_HEAP_OVERFLOW,
    BUG_USE_AFTER_FREE,
    HeapBug,
)

from .conftest import requires_engine, requires_gcc


def _ops(*lines: tuple[int, str]) -> list[dict]:
    """Build a rizin-style op list ({offset, disasm}) from (addr, text) pairs."""
    return [{"offset": a, "disasm": t} for a, t in lines]


# --- pure-unit dataflow: double free -----------------------------------------


def test_detects_double_free():
    ops = _ops(
        (0x1000, "mov edi, 0x20"),
        (0x1005, "call sym.imp.malloc"),
        (0x100a, "mov qword [var_10h], rax"),
        (0x100e, "mov rax, qword [var_10h]"),
        (0x1012, "mov rdi, rax"),
        (0x1015, "call sym.imp.free"),
        (0x101a, "mov rax, qword [var_10h]"),
        (0x101e, "mov rdi, rax"),
        (0x1021, "call sym.imp.free"),
    )
    _sites, bugs = _analyze_function("sym.vuln", ops)
    df = [b for b in bugs if b.bug_class == BUG_DOUBLE_FREE]
    assert len(df) == 1
    assert df[0].vaddr == 0x1021  # the SECOND free is what makes it a bug
    assert df[0].confidence == "high"
    assert "0x1015" in df[0].pattern and "0x1021" in df[0].pattern


# --- pure-unit dataflow: use-after-free --------------------------------------


def test_detects_use_after_free_via_call():
    ops = _ops(
        (0x1000, "mov edi, 0x40"),
        (0x1005, "call sym.imp.malloc"),
        (0x100a, "mov qword [var_10h], rax"),
        (0x100e, "mov rax, qword [var_10h]"),
        (0x1012, "mov rdi, rax"),
        (0x1015, "call sym.imp.free"),
        (0x101a, "mov rax, qword [var_10h]"),
        (0x101e, "mov rsi, rax"),
        (0x1021, "mov edi, 0x1"),
        (0x1026, "call sym.imp.write"),
    )
    _sites, bugs = _analyze_function("sym.vuln", ops)
    uaf = [b for b in bugs if b.bug_class == BUG_USE_AFTER_FREE]
    assert len(uaf) == 1
    assert uaf[0].vaddr == 0x1026
    assert "write" in uaf[0].pattern


def test_reassignment_clears_uaf():
    # Freed, then the slot gets a FRESH malloc before use -> NOT a UAF (safe reuse).
    ops = _ops(
        (0x1000, "mov edi, 0x40"),
        (0x1005, "call sym.imp.malloc"),
        (0x100a, "mov qword [var_10h], rax"),
        (0x100e, "mov rdi, qword [var_10h]"),
        (0x1012, "call sym.imp.free"),
        (0x1017, "mov edi, 0x40"),
        (0x101c, "call sym.imp.malloc"),
        (0x1021, "mov qword [var_10h], rax"),  # reassigned -> live again
        (0x1025, "mov rsi, qword [var_10h]"),
        (0x1029, "call sym.imp.write"),
    )
    _sites, bugs = _analyze_function("sym.vuln", ops)
    assert not [b for b in bugs if b.bug_class == BUG_USE_AFTER_FREE]
    assert not [b for b in bugs if b.bug_class == BUG_DOUBLE_FREE]


def test_null_out_clears_dangling():
    ops = _ops(
        (0x1000, "mov edi, 0x40"),
        (0x1005, "call sym.imp.malloc"),
        (0x100a, "mov qword [var_10h], rax"),
        (0x100e, "mov rdi, qword [var_10h]"),
        (0x1012, "call sym.imp.free"),
        (0x1017, "mov qword [var_10h], 0"),  # p = NULL
    )
    _sites, bugs = _analyze_function("sym.vuln", ops)
    assert bugs == []


# --- pure-unit dataflow: heap overflow ---------------------------------------


def test_detects_heap_overflow_read():
    ops = _ops(
        (0x1000, "mov edi, 0x10"),  # malloc(16)
        (0x1005, "call sym.imp.malloc"),
        (0x100a, "mov qword [var_10h], rax"),
        (0x100e, "mov rax, qword [var_10h]"),
        (0x1012, "mov edx, 0x80"),  # read 128
        (0x1017, "mov rsi, rax"),
        (0x101a, "mov edi, 0"),
        (0x101f, "call sym.imp.read"),
    )
    _sites, bugs = _analyze_function("sym.vuln", ops)
    ovf = [b for b in bugs if b.bug_class == BUG_HEAP_OVERFLOW]
    assert len(ovf) == 1
    assert "128" in ovf[0].pattern and "16" in ovf[0].pattern


def test_calloc_total_size_used_for_overflow():
    # calloc(nmemb=4, size=8) => a 32-byte chunk; read 128 overflows it.
    ops = _ops(
        (0x1000, "mov esi, 0x8"),
        (0x1005, "mov edi, 0x4"),
        (0x100a, "call sym.imp.calloc"),
        (0x100f, "mov qword [var_10h], rax"),
        (0x1013, "mov rax, qword [var_10h]"),
        (0x1017, "mov edx, 0x80"),
        (0x101c, "mov rsi, rax"),
        (0x101f, "call sym.imp.read"),
    )
    _sites, bugs = _analyze_function("sym.vuln", ops)
    ovf = [b for b in bugs if b.bug_class == BUG_HEAP_OVERFLOW]
    assert len(ovf) == 1
    assert "32" in ovf[0].pattern  # 4 * 8


def test_bounded_read_is_not_overflow():
    ops = _ops(
        (0x1000, "mov edi, 0x80"),  # malloc(128)
        (0x1005, "call sym.imp.malloc"),
        (0x100a, "mov qword [var_10h], rax"),
        (0x100e, "mov rax, qword [var_10h]"),
        (0x1012, "mov edx, 0x10"),  # read 16 (<128)
        (0x1017, "mov rsi, rax"),
        (0x101f, "call sym.imp.read"),
    )
    _sites, bugs = _analyze_function("sym.vuln", ops)
    assert not [b for b in bugs if b.bug_class == BUG_HEAP_OVERFLOW]


# --- dangling precursor only for non-stack slots -----------------------------


def test_stack_local_free_before_return_is_not_dangling():
    ops = _ops(
        (0x1000, "mov edi, 0x40"),
        (0x1005, "call sym.imp.malloc"),
        (0x100a, "mov qword [var_10h], rax"),
        (0x100e, "mov rdi, qword [var_10h]"),
        (0x1012, "call sym.imp.free"),
        (0x1017, "ret"),
    )
    _sites, bugs = _analyze_function("sym.vuln", ops)
    assert not [b for b in bugs if b.bug_class == BUG_DANGLING_POINTER]


# --- allocator model ----------------------------------------------------------


def test_model_has_primitive_and_technique_for_each_class():
    for bc in (BUG_USE_AFTER_FREE, BUG_DOUBLE_FREE, BUG_HEAP_OVERFLOW):
        m = model_for(bc, "2.39")
        assert m is not None
        assert m.primitive and m.technique and m.explanation
        assert m.exploit_path and m.unknowns


def test_hardening_note_names_the_host_glibc():
    m = model_for(BUG_DOUBLE_FREE, "2.39")
    assert "2.39" in m.hardening


def test_old_glibc_gets_naive_works_note():
    m = model_for(BUG_DOUBLE_FREE, "2.27")
    assert "predates the tcache key" in m.hardening


def test_parse_glibc():
    assert _parse_glibc("2.39") == (2, 39)
    assert _parse_glibc("glibc 2.31-ubuntu") == (2, 31)
    assert _parse_glibc(None) is None
    assert _parse_glibc("weird") is None


def test_enrich_adds_straightline_caveat():
    bug = HeapBug(bug_class=BUG_DOUBLE_FREE, title="Double free")
    enrich(bug, "2.39")
    assert any("straight-line" in u for u in bug.unknowns)


def test_rank_bugs_high_before_low():
    bugs = [
        HeapBug(bug_class=BUG_DANGLING_POINTER, title="d", confidence="low", vaddr=0x10),
        HeapBug(bug_class=BUG_DOUBLE_FREE, title="df", confidence="high", vaddr=0x20),
    ]
    ranked = rank_bugs(bugs)
    assert ranked[0].confidence == "high"


# --- never-fail floor ---------------------------------------------------------


def test_floor_on_non_elf(tmp_path):
    p = tmp_path / "notes.txt"
    p.write_text("not an ELF at all\n")
    report = analyze_heap(str(p))
    assert report.ok is True
    assert report.assist_only is True
    assert report.bugs == []  # nothing fabricated
    # JSON-clean even in the degraded case.
    json.dumps(dataclasses.asdict(report))


def test_assist_only_is_always_true():
    # Even a report built from scratch must carry the assist-only contract.
    from core.heap.models import HeapReport

    assert HeapReport().assist_only is True


# --- integration: real compiled binaries -------------------------------------


@requires_engine
@requires_gcc
def test_end_to_end_detects_all_three_classes(tmp_path):
    src = tmp_path / "h.c"
    src.write_text(
        "#include <stdio.h>\n#include <stdlib.h>\n#include <unistd.h>\n"
        "void uaf(void){ char*p=malloc(64); read(0,p,64); free(p); printf(\"%s\",p); }\n"
        "void df(void){ char*q=malloc(32); free(q); free(q); }\n"
        "void ovf(void){ char*b=malloc(16); read(0,b,128); }\n"
        "int main(){ uaf(); df(); ovf(); return 0; }\n"
    )
    import subprocess

    out = tmp_path / "h"
    rc = subprocess.run(
        ["gcc", str(src), "-o", str(out), "-fno-stack-protector", "-no-pie", "-w"],
        capture_output=True, timeout=60, check=False,
    )
    if rc.returncode != 0:
        pytest.skip("could not compile heap fixture")

    report = analyze_heap(str(out))
    assert report.analyzed is True
    classes = {b.bug_class for b in report.bugs}
    assert {BUG_USE_AFTER_FREE, BUG_DOUBLE_FREE, BUG_HEAP_OVERFLOW} <= classes
    # Every bug cites a concrete address and names a primitive (principle 2).
    for b in report.bugs:
        assert b.vaddr is not None
        assert b.primitive


@requires_engine
@requires_gcc
def test_dynamic_corroboration_catches_double_free(tmp_path):
    src = tmp_path / "df.c"
    src.write_text(
        "#include <stdlib.h>\n"
        "int main(){ char*p=malloc(32); free(p); free(p); return 0; }\n"
    )
    import subprocess

    out = tmp_path / "df"
    rc = subprocess.run(
        ["gcc", str(src), "-o", str(out), "-fno-stack-protector", "-no-pie", "-w"],
        capture_output=True, timeout=60, check=False,
    )
    if rc.returncode != 0:
        pytest.skip("could not compile double-free fixture")

    report = analyze_heap(str(out), HeapOptions(dynamic=True))
    assert report.dynamic is not None and report.dynamic.ran
    # On a modern glibc this aborts with the tcache double-free message.
    if report.dynamic.confirms is not None:
        assert report.dynamic.confirms == BUG_DOUBLE_FREE
        assert report.dynamic.glibc_error


# --- integration: the detection benchmark ------------------------------------


@requires_engine
@requires_gcc
def test_heap_bench_no_false_positives_and_full_recall(tmp_path):
    from core.eval import run_heap_bench

    report = run_heap_bench(Path(tmp_path))
    assert not report.compile_failures
    # The load-bearing honesty guarantees: nothing invented on controls, nothing missed.
    assert report.total_false_positives == 0
    for bc in ("use_after_free", "double_free", "heap_overflow"):
        assert report.per_class[bc].recall == 1.0
        assert report.per_class[bc].precision == 1.0


@requires_engine
@requires_gcc
def test_heap_bench_is_assist_only(tmp_path):
    from core.eval import run_heap_bench

    assert run_heap_bench(Path(tmp_path)).assist_only is True
