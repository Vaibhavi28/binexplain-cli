"""Pure extractor tests — canned rizin JSON in, dataclasses out. No engine required.

These nail the heuristics (checksec mapping, FORTIFY-from-*_chk, import categories,
win() regex, string categories, RWX flag) deterministically and fast.
"""

from __future__ import annotations

from core.recon.checksec import build_protections
from core.recon.imports import classify_imports, dangerous_subset
from core.recon.sections import extract_sections
from core.recon.strings import extract_strings
from core.recon.symbols import extract_symbols

# --- shapes captured from real `rz-bin -I/-i/-s/-S/-z` output ------------------

BIN_VULN = {
    "arch": "x86", "bits": 64, "class": "ELF64", "endian": "LE", "bintype": "elf",
    "os": "linux", "nx": False, "pie": False, "canary": False, "relro": "no",
    "fortify_source": False, "static": False, "stripped": False, "rpath": "NONE",
}
BIN_HARDENED = {
    "arch": "x86", "bits": 64, "class": "ELF64", "endian": "LE", "bintype": "elf",
    "nx": True, "pie": True, "canary": True, "relro": "full", "stripped": False,
}

IMPORTS_VULN = [
    {"name": "gets", "plt": 0x401050, "type": "FUNC", "bind": "GLOBAL"},
    {"name": "system", "plt": 0x401060, "type": "FUNC", "bind": "GLOBAL"},
    {"name": "puts", "plt": 0x401070, "type": "FUNC", "bind": "GLOBAL"},
    {"name": "setvbuf", "plt": 0x401080, "type": "FUNC", "bind": "GLOBAL"},
]
IMPORTS_HARDENED = [
    {"name": "__stack_chk_fail", "plt": 0x1050, "type": "FUNC", "bind": "GLOBAL"},
    {"name": "__printf_chk", "plt": 0x1060, "type": "FUNC", "bind": "GLOBAL"},
    {"name": "strncpy", "plt": 0x1070, "type": "FUNC", "bind": "GLOBAL"},
]


def test_checksec_vulnerable_binary():
    imports = classify_imports(IMPORTS_VULN)
    p = build_protections(BIN_VULN, imports)
    assert p.nx is False
    assert p.pie is False
    assert p.canary is False
    assert p.relro == "none"
    assert p.fortify is False


def test_checksec_hardened_binary():
    imports = classify_imports(IMPORTS_HARDENED)
    p = build_protections(BIN_HARDENED, imports)
    assert p.nx is True
    assert p.pie is True
    assert p.relro == "full"
    assert p.canary is True
    assert "__stack_chk_fail" in p.canary_evidence
    # FORTIFY derived from the *_chk import even if the flag were absent.
    assert p.fortify is True
    assert "__printf_chk" in p.fortify_evidence


def test_pie_falls_back_to_pic_key():
    p = build_protections({"pic": True, "nx": True}, [])
    assert p.pie is True


def test_dangerous_import_classification_and_addresses():
    imports = classify_imports(IMPORTS_VULN)
    dang = dangerous_subset(imports)
    by_name = {i.name: i for i in dang}
    assert "gets" in by_name and by_name["gets"].category == "overflow"
    assert "system" in by_name and by_name["system"].category == "exec"
    # evidence specificity: the PLT address is a real int
    assert isinstance(by_name["gets"].plt, int)
    assert by_name["gets"].plt == 0x401050
    assert "puts" not in by_name  # benign, not flagged


def test_win_candidates_matched_with_address():
    raw = [
        {"name": "win", "vaddr": 0x401196, "type": "FUNC", "bind": "GLOBAL", "is_imported": False},
        {"name": "main", "vaddr": 0x4011a6, "type": "FUNC", "is_imported": False},
        {"name": "system", "vaddr": 0x401060, "type": "FUNC", "is_imported": True},
        {"name": "no_addr_win", "vaddr": 0xFFFFFFFFFFFFFFFF, "type": "FUNC", "is_imported": False},
    ]
    _all_syms, wins = extract_symbols(raw)
    names = {s.name for s in wins}
    assert "win" in names
    assert "main" not in names
    # imported system is excluded (only defined funcs are ret2win targets)
    assert "system" not in names
    # sentinel address is dropped
    assert "no_addr_win" not in names
    win = next(s for s in wins if s.name == "win")
    assert win.vaddr == 0x401196


def test_string_categories():
    raw = [
        {"string": "/bin/sh", "vaddr": 0x402004, "paddr": 0x2004, "section": ".rodata"},
        {"string": "%s %d %n", "vaddr": 0x402010, "section": ".rodata"},
        {"string": "flag{example}", "vaddr": 0x402020, "section": ".rodata"},
        {"string": "/usr/lib/x.so", "vaddr": 0x402030, "section": ".rodata"},
        {"string": "boring filler words", "vaddr": 0x402040, "section": ".rodata"},
    ]
    out = {s.value: s.category for s in extract_strings(raw)}
    assert out["/bin/sh"] == "shell"
    assert out["%s %d %n"] == "format"
    assert out["flag{example}"] == "flag"
    assert "boring filler words" not in out  # uncategorized dropped


def test_section_rwx_flag():
    raw = [
        {"name": ".text", "vaddr": 0x401000, "vsize": 0x200, "size": 0x200, "perm": "-r-x"},
        {"name": ".bss", "vaddr": 0x404000, "vsize": 0x40, "size": 0, "perm": "-rwx"},
        {"name": "", "vaddr": 0xFFFFFFFFFFFFFFFF, "perm": "----"},  # NULL section dropped
    ]
    secs = extract_sections(raw)
    by_name = {s.name: s for s in secs}
    assert "" not in by_name
    assert by_name[".text"].writable_exec is False
    assert by_name[".bss"].writable_exec is True
