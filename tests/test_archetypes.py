"""Phase 1 archetype classification.

Driven by synthetic ReconReports — each test dials exactly the facts an archetype
needs, so the detector logic is pinned deterministically without compiling anything.
End-to-end behaviour on real ELFs is covered by the eval harness (Phase 2).
"""

from __future__ import annotations

import dataclasses
import json

from core.archetypes import ArchetypeSpec, classify
from core.recon.models import (
    FileFacts,
    Gadget,
    Import,
    InterestingString,
    Protections,
    ReconReport,
    Section,
    Symbol,
)


def _report(
    *,
    linking="dynamic",
    pie=False,
    nx=True,
    canary=False,
    relro="partial",
    imports=None,
    wins=None,
    strings=None,
    gadgets=None,
    sections=None,
    bintype="elf",
) -> ReconReport:
    imps = [Import(**i) if isinstance(i, dict) else i for i in (imports or [])]
    return ReconReport(
        engine="test",
        file=FileFacts(
            path="/t", bintype=bintype, arch="x86", bits=64, linking=linking, pie=pie
        ),
        protections=Protections(nx=nx, pie=pie, relro=relro, canary=canary),
        imports=imps,
        dangerous_imports=[i for i in imps if i.category],
        win_candidates=[Symbol(**w) if isinstance(w, dict) else w for w in (wins or [])],
        strings=[InterestingString(**s) if isinstance(s, dict) else s for s in (strings or [])],
        gadgets=[Gadget(**g) if isinstance(g, dict) else g for g in (gadgets or [])],
        sections=[Section(**s) if isinstance(s, dict) else s for s in (sections or [])],
    )


def _names(result):
    return [c.archetype for c in result.candidates]


def _by_name(result, name):
    return next((c for c in result.candidates if c.archetype == name), None)


# --- individual archetypes -----------------------------------------------------


def test_ret2win_is_top_with_win_and_overflow():
    r = _report(
        nx=False,
        canary=False,
        imports=[
            {"name": "gets", "plt": 0x401050, "category": "overflow"},
            {"name": "system", "plt": 0x401060, "category": "exec"},
        ],
        wins=[{"name": "win", "vaddr": 0x401196, "type": "FUNC"}],
        strings=[{"value": "/bin/sh", "vaddr": 0x402004, "category": "shell"}],
    )
    result = classify(r)
    assert result.candidates[0].archetype == "ret2win"
    assert result.candidates[0].confidence == "high"
    # evidence is concrete (addresses present) and unknowns are stated
    top = result.candidates[0]
    assert any(e.addr == 0x401196 for e in top.evidence)
    assert top.unknowns


def test_ret2shellcode_on_nx_disabled():
    r = _report(
        nx=False,
        imports=[{"name": "gets", "plt": 0x401050, "category": "overflow"}],
        sections=[Section(name=".bss", vaddr=0x404000, perm="-rwx", writable_exec=True)],
    )
    result = classify(r)
    sc = _by_name(result, "ret2shellcode")
    assert sc is not None and sc.confidence == "high"
    # ret2libc must NOT appear: NX disabled negates it
    assert "ret2libc" not in _names(result)


def test_ret2libc_promoted_with_system_and_binsh():
    r = _report(
        nx=True,
        linking="dynamic",
        imports=[
            {"name": "read", "plt": 0x401050, "category": "overflow"},
            {"name": "system", "plt": 0x401060, "category": "exec"},
            {"name": "puts", "plt": 0x401070},
        ],
        strings=[{"value": "/bin/sh", "vaddr": 0x402004, "category": "shell"}],
        gadgets=[{"vaddr": 0x401200, "insns": "pop rdi ; ret", "kind": "pop_rdi"}],
    )
    result = classify(r)
    libc = _by_name(result, "ret2libc")
    assert libc is not None
    # base MEDIUM promoted to HIGH by exec_import + bin_sh_string
    assert libc.confidence == "high"


def test_plain_rop_with_arg_gadgets_outranks_srop():
    # arg-setup gadgets (pop rdi) make a clean execve chain feasible → plain ROP,
    # promoted to HIGH and ranked above SROP.
    r = _report(
        nx=True,
        linking="static",
        imports=[{"name": "read", "plt": 0x401050, "category": "overflow"}],
        gadgets=[
            {"vaddr": 0x401200, "insns": "syscall", "kind": "syscall"},
            {"vaddr": 0x401210, "insns": "pop rax ; ret", "kind": "pop_rax"},
            {"vaddr": 0x401220, "insns": "pop rdi ; ret", "kind": "pop_rdi"},
        ],
    )
    result = classify(r)
    rop = _by_name(result, "rop")
    assert rop is not None and rop.confidence == "high"
    assert result.candidates[0].archetype == "rop"


def test_srop_outranks_rop_without_arg_gadgets():
    # no pop rdi → ROP can't set execve args → SROP is the preferred reading.
    r = _report(
        nx=True,
        linking="static",
        imports=[{"name": "read", "plt": 0x401050, "category": "overflow"}],
        gadgets=[
            {"vaddr": 0x401200, "insns": "syscall", "kind": "syscall"},
            {"vaddr": 0x401210, "insns": "pop rax ; ret", "kind": "pop_rax"},
        ],
    )
    result = classify(r)
    assert result.candidates[0].archetype == "srop"


def test_format_string_needs_format_and_reader():
    r = _report(
        nx=True,
        relro="partial",
        imports=[
            {"name": "printf", "plt": 0x401050, "category": "format"},
            {"name": "fgets", "plt": 0x401060, "category": "overflow"},
        ],
    )
    result = classify(r)
    fs = _by_name(result, "format_string")
    assert fs is not None
    # got_writable (partial RELRO) promotes LOW → MEDIUM
    assert fs.confidence == "medium"
    # and the crux unknown is spelled out
    assert any("attacker-controlled" in u for u in fs.unknowns)


def test_format_string_not_emitted_without_input_reader():
    r = _report(imports=[{"name": "printf", "plt": 0x401050, "category": "format"}])
    assert "format_string" not in _names(classify(r))


def test_ret2dlresolve_dynamic_nopie_partialrelro():
    r = _report(
        nx=True,
        linking="dynamic",
        pie=False,
        relro="partial",
        imports=[{"name": "read", "plt": 0x401050, "category": "overflow"}],
    )
    result = classify(r)
    assert "ret2dlresolve" in _names(result)


def test_ret2dlresolve_suppressed_by_full_relro():
    r = _report(
        nx=True, linking="dynamic", pie=False, relro="full",
        imports=[{"name": "read", "plt": 0x401050, "category": "overflow"}],
    )
    assert "ret2dlresolve" not in _names(classify(r))


def test_srop_on_syscall_plus_overflow():
    r = _report(
        nx=True,
        linking="static",
        imports=[{"name": "read", "plt": 0x401050, "category": "overflow"}],
        gadgets=[
            {"vaddr": 0x401200, "insns": "syscall", "kind": "syscall"},
            {"vaddr": 0x401210, "insns": "pop rax ; ret", "kind": "pop_rax"},
        ],
    )
    result = classify(r)
    srop = _by_name(result, "srop")
    assert srop is not None
    # pop_rax promotes LOW → MEDIUM
    assert srop.confidence == "medium"


def test_canary_leak_requires_canary_and_leak():
    r = _report(
        nx=True,
        canary=True,
        imports=[
            {"name": "gets", "plt": 0x401050, "category": "overflow"},
            {"name": "printf", "plt": 0x401060, "category": "format"},
        ],
    )
    result = classify(r)
    cl = _by_name(result, "canary_leak")
    assert cl is not None and cl.confidence == "medium"


# --- rules that must hold across the board ------------------------------------


def test_heap_is_flag_only_never_an_archetype():
    r = _report(
        imports=[
            {"name": "malloc", "plt": 0x401050, "category": "memperm"},
            {"name": "free", "plt": 0x401060, "category": "memperm"},
        ]
    )
    result = classify(r)
    assert "heap" not in " ".join(_names(result))  # no heap archetype
    assert any(s.signal == "heap_use" for s in result.smells)  # but flagged


def test_output_is_ranked_by_confidence():
    r = _report(
        nx=False,
        imports=[
            {"name": "gets", "plt": 0x401050, "category": "overflow"},
            {"name": "system", "plt": 0x401060, "category": "exec"},
        ],
        wins=[{"name": "win", "vaddr": 0x401196, "type": "FUNC"}],
    )
    ranks = [classify(r).candidates[i].confidence for i in range(len(classify(r).candidates))]
    order = ["high", "medium", "low"]
    assert ranks == sorted(ranks, key=order.index)


def test_non_executable_input_yields_no_classification():
    r = _report(bintype=None)
    result = classify(r)
    assert result.candidates == []
    assert any("not a recognized" in n for n in result.notes)


def test_result_is_json_clean():
    r = _report(
        nx=False,
        imports=[{"name": "gets", "plt": 0x401050, "category": "overflow"}],
        wins=[{"name": "win", "vaddr": 0x401196, "type": "FUNC"}],
    )
    data = json.loads(json.dumps(dataclasses.asdict(classify(r))))
    assert data["schema_version"] == 1
    assert data["candidates"][0]["archetype"] == "ret2win"


def test_user_added_spec_same_format():
    # a user's detector, defined in the identical declarative shape (from a dict)
    spec = ArchetypeSpec.from_dict(
        {
            "name": "my_custom",
            "title": "custom path",
            "summary": "demo of a user-added detector",
            "required": ["overflow_vector", "win_function"],
            "base_conf": "high",
        }
    )
    r = _report(
        imports=[{"name": "gets", "plt": 0x401050, "category": "overflow"}],
        wins=[{"name": "win", "vaddr": 0x401196, "type": "FUNC"}],
    )
    result = classify(r, specs=[spec])
    assert _names(result) == ["my_custom"]
    assert result.candidates[0].confidence == "high"
