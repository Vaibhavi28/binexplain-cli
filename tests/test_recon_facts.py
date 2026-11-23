"""End-to-end recon against real compiled ELFs. Skipped if no engine / no gcc."""

from __future__ import annotations

from core.engines.base import probe_engines
from core.recon import ReconOptions, run_recon

from .conftest import requires_engine, requires_gcc


@requires_engine
@requires_gcc
def test_vulnerable_binary_facts(vuln_elf):
    r = run_recon(str(vuln_elf))
    assert r.ok
    assert r.file.bintype == "elf"
    assert r.file.arch == "x86"
    assert r.protections.nx is False
    assert r.protections.canary is False
    assert r.protections.pie is False


@requires_engine
@requires_gcc
def test_vulnerable_binary_has_overflow_import_with_address(vuln_elf):
    r = run_recon(str(vuln_elf))
    strcpy = next((i for i in r.dangerous_imports if i.name == "strcpy"), None)
    assert strcpy is not None, "strcpy() should be flagged dangerous"
    assert strcpy.category == "overflow"
    assert isinstance(strcpy.plt, int) and strcpy.plt > 0  # evidence specificity
    # the shell primitive is also surfaced
    assert any(i.name == "system" and i.category == "exec" for i in r.dangerous_imports)


@requires_engine
@requires_gcc
def test_vulnerable_binary_win_candidate(vuln_elf):
    r = run_recon(str(vuln_elf))
    win = next((s for s in r.win_candidates if s.name == "win"), None)
    assert win is not None, "win() should be a ret2win candidate"
    assert isinstance(win.vaddr, int) and win.vaddr > 0


@requires_engine
@requires_gcc
def test_vulnerable_binary_shell_string(vuln_elf):
    r = run_recon(str(vuln_elf))
    shells = [s for s in r.strings if s.category == "shell"]
    assert any("/bin/sh" in s.value for s in shells)


@requires_engine
@requires_gcc
def test_hardened_binary_protections(hardened_elf):
    r = run_recon(str(hardened_elf))
    assert r.protections.canary is True
    assert r.protections.pie is True
    assert r.protections.relro == "full"


@requires_gcc
def test_curated_gadgets_present(vuln_elf):
    if not probe_engines().rzpipe:
        import pytest

        pytest.skip("gadget search needs rzpipe")
    r = run_recon(str(vuln_elf))
    assert r.gadgets_searched is True
    kinds = {g.kind for g in r.gadgets}
    assert "ret" in kinds or "pop_rdi" in kinds
    for g in r.gadgets:
        assert isinstance(g.vaddr, int)  # every gadget carries an address


@requires_gcc
def test_full_gadget_flag_enumerates_more(vuln_elf):
    if not probe_engines().rzpipe:
        import pytest

        pytest.skip("gadget search needs rzpipe")
    curated = run_recon(str(vuln_elf), ReconOptions(full_gadgets=False))
    full = run_recon(str(vuln_elf), ReconOptions(full_gadgets=True))
    assert len(full.gadgets) >= len(curated.gadgets)


# --- committed prebuilt fixture (no gcc needed, only an engine) ---------------


@requires_engine
def test_prebuilt_fixture_facts(prebuilt_vuln):
    r = run_recon(str(prebuilt_vuln))
    assert r.ok and r.file.bintype == "elf"
    assert r.protections.nx is False
    assert r.protections.canary is False
    assert any(s.name == "win" for s in r.win_candidates)
    assert any(i.name == "strcpy" for i in r.dangerous_imports)
    assert any("/bin/sh" in s.value for s in r.strings if s.category == "shell")


@requires_engine
def test_prebuilt_fixture_no_false_win_candidate(prebuilt_vuln):
    # runtime symbols like _dl_relocate_static_pie must not be flagged as win().
    r = run_recon(str(prebuilt_vuln))
    names = {s.name for s in r.win_candidates}
    assert not any("relocate" in n for n in names)
