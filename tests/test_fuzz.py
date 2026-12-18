"""Fuzzing-based discovery: engine wrapper, triage, dedup, the solve chain, and a real
end-to-end campaign against a deliberately-crashable binary.

Split so most of the logic is tested WITHOUT running AFL (triage grading, dedup, seed
prep, the chain promotion, graceful no-AFL degradation), and a single integration test
runs a genuine time-budgeted campaign. That integration test needs a coverage-capable
mode to be deterministic: it fuzzes a source-less binary under QEMU mode when available,
and otherwise an afl-cc-instrumented build. With neither (blind black-box only) the search
is too stochastic to assert on, so it is skipped with a clear reason rather than made flaky.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from core.archetypes.models import Classification, ClassificationResult
from core.dynamic.models import CrashTrace
from core.engines.afl import probe_afl
from core.fuzz import FuzzOptions, run_fuzz
from core.fuzz.campaign import build_capabilities
from core.fuzz.models import EXPLOITABLE, MAYBE, UNLIKELY, Crash
from core.fuzz.seeds import drop_seed, load_seed_bytes, prepare_seeds
from core.fuzz.triage import dedup, triage_crash

from .conftest import _compile, requires_gcc

requires_afl = pytest.mark.skipif(
    shutil.which("afl-fuzz") is None, reason="afl-fuzz not on PATH (AFL++ not installed)"
)

# read() into a 64-byte buffer with no stack protector and no post-processing: a long
# stdin input smashes the saved return address and the function returns straight into the
# overflow bytes — a clean control-flow hijack, the crash site fuzzing reaches by simply
# growing its input. (No puts()/strlen afterwards, which would add an unrelated crash site.)
_CRASH_C = r"""
#include <unistd.h>
#include <stdio.h>
void vuln(void){ char b[64]; read(0, b, 1024); }
int main(void){ setvbuf(stdout,0,2,0); vuln(); return 0; }
"""


# --------------------------------------------------------------------------- unit: seeds


def test_prepare_seeds_synthetic(tmp_path):
    n = prepare_seeds(str(tmp_path / "in"))
    assert n >= 3
    seeds = load_seed_bytes(str(tmp_path / "in"))
    assert len(seeds) == n
    assert all(len(s) > 0 for s in seeds)  # a zero-length seed would be useless


def test_prepare_seeds_prefers_corpus(tmp_path):
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "a").write_bytes(b"custom-seed")
    n = prepare_seeds(str(tmp_path / "in"), corpus_dir=str(corpus))
    assert n == 1
    assert load_seed_bytes(str(tmp_path / "in")) == [b"custom-seed"]


def test_drop_seed_removes_crasher(tmp_path):
    prepare_seeds(str(tmp_path / "in"))
    before = load_seed_bytes(str(tmp_path / "in"))
    drop_seed(str(tmp_path / "in"), before[0])
    assert before[0] not in load_seed_bytes(str(tmp_path / "in"))


# ------------------------------------------------------------------- unit: triage grading


def _fake_trace(**kw):
    base = {
        "signal_name": "SIGSEGV", "fault_pc": None, "fault_addr": None,
        "control_hijack": False, "registers": {}, "disasm_at_pc": None,
    }
    base.update(kw)
    return CrashTrace(**base)


def test_triage_rip_control_is_exploitable(monkeypatch):
    monkeypatch.setattr(
        "core.fuzz.triage.trace_crash",
        lambda *a, **k: _fake_trace(fault_pc=0x4141414141, fault_addr=0x4141414141,
                                    control_hijack=True),
    )
    c = triage_crash("/bin/true", b"A" * 100, afl_signal=11)
    assert c.exploitability == EXPLOITABLE
    assert c.rip_control is True
    assert c.crash_site == "ip-hijack"
    assert c.triaged is True


def test_triage_write_primitive_is_maybe(monkeypatch):
    monkeypatch.setattr(
        "core.fuzz.triage.trace_crash",
        lambda *a, **k: _fake_trace(
            fault_pc=0x401196, fault_addr=0x41414141,
            disasm_at_pc="mov DWORD PTR [rax],edx",
        ),
    )
    c = triage_crash("/bin/true", b"A" * 100, afl_signal=11)
    assert c.exploitability == MAYBE
    assert c.write_primitive is True
    assert c.crash_site == hex(0x401196)


def test_triage_sigabrt_is_unlikely(monkeypatch):
    monkeypatch.setattr(
        "core.fuzz.triage.trace_crash",
        lambda *a, **k: _fake_trace(signal_name="SIGABRT", fault_pc=0x401200, fault_addr=0),
    )
    c = triage_crash("/bin/true", b"A" * 100, afl_signal=6)
    assert c.exploitability == UNLIKELY
    assert "mitigation" in " ".join(c.reasons).lower()


def test_triage_without_tracer_falls_back_to_signal(monkeypatch):
    monkeypatch.setattr("core.fuzz.triage.trace_crash", lambda *a, **k: None)
    c = triage_crash("/bin/true", b"A" * 100, afl_signal=11)
    assert c.triaged is False
    assert c.signal_name == "SIGSEGV"
    assert c.exploitability in (MAYBE, UNLIKELY)  # unconfirmed without a trace


# ------------------------------------------------------------------------- unit: dedup


def test_dedup_collapses_site_keeps_best_and_orders():
    crashes = [
        Crash(crash_site="0x401000", exploitability=UNLIKELY, input_len=10),
        Crash(crash_site="0x401000", exploitability=MAYBE, input_len=20),  # same site, better
        Crash(crash_site="ip-hijack", exploitability=EXPLOITABLE, input_len=88),
    ]
    out = dedup(crashes)
    assert len(out) == 2  # the two 0x401000 entries collapsed
    assert out[0].exploitability == EXPLOITABLE  # most-exploitable first
    assert out[1].exploitability == MAYBE  # the better of the collapsed pair survived


# ----------------------------------------------------------------- unit: solve-chain promote


def test_promote_fuzz_discovery_injects_when_missing():
    from core.exploit.solve import _promote_fuzz_discovery

    class _R:  # minimal stand-in for a ReconReport
        win_candidates = ()

    classification = ClassificationResult(
        candidates=[Classification(archetype="format_string", title="fmt", summary="")]
    )
    crash = Crash(rip_control=True, fault_pc=0x401500, input_len=88)
    promoted = _promote_fuzz_discovery(classification, _R(), crash)
    assert promoted == "rop"  # no win() -> plain rop
    assert classification.candidates[0].archetype == "rop"


def test_promote_fuzz_discovery_noop_when_stack_smash_ranked():
    from core.exploit.solve import _promote_fuzz_discovery

    class _R:
        win_candidates = ()

    classification = ClassificationResult(
        candidates=[Classification(archetype="ret2win", title="r2w", summary="")]
    )
    crash = Crash(rip_control=True, fault_pc=0x401500, input_len=88)
    assert _promote_fuzz_discovery(classification, _R(), crash) is None  # already ranked


# ------------------------------------------------------------- unit: graceful no-AFL path


def test_run_fuzz_without_afl_is_honest(monkeypatch, tmp_path):
    from core.engines import afl as afl_engine
    from core.fuzz import campaign as camp

    afl_engine.probe_afl.cache_clear()
    monkeypatch.setattr(
        camp, "probe_afl",
        lambda: afl_engine.AflProbe(None, None, None, None, "core"),
    )
    target = tmp_path / "x"
    target.write_bytes(b"\x7fELF")
    report = run_fuzz(str(target), FuzzOptions(budget_s=5))
    assert report.ran is False
    assert report.blocker and "AFL" in report.blocker
    assert "install" in report.next_step.lower()


# ---------------------------------------------------------------- integration: real campaign


def _coverage_target(tmp: Path) -> Path | None:
    """A crashable binary that a campaign can reliably crack: plain under QEMU mode,
    otherwise afl-cc instrumented. None when no coverage mode is available."""
    probe = probe_afl()
    if probe.qemu_mode:
        return _compile(tmp, "crashme", _CRASH_C, ["-fno-stack-protector", "-no-pie", "-w"])
    if probe.afl_cc:
        src = tmp / "crashme.c"
        out = tmp / "crashme_afl"
        src.write_text(_CRASH_C)
        proc = subprocess.run(
            [probe.afl_cc, str(src), "-o", str(out),
             "-fno-stack-protector", "-no-pie", "-w"],
            capture_output=True, timeout=120, check=False,
            env={**__import__("os").environ, "AFL_QUIET": "1"},
        )
        return out if proc.returncode == 0 and out.exists() else None
    return None


@requires_afl
@requires_gcc
def test_fuzz_finds_and_triages_crash(tmp_path):
    probe = probe_afl()
    if not (probe.qemu_mode or probe.afl_cc):
        pytest.skip("no coverage-capable AFL mode (QEMU/instrumented) — black-box too flaky")
    target = _coverage_target(tmp_path)
    if target is None:
        pytest.skip("could not build a coverage-capable crashable binary")

    report = run_fuzz(
        str(target),
        FuzzOptions(budget_s=45, stop_on_first_crash=True, durable_dir=str(tmp_path / "cr")),
    )
    assert report.ran is True
    assert report.capabilities.afl_present is True
    assert report.capabilities.coverage is True  # we selected a coverage mode
    assert report.unique_crashes >= 1, f"no crash found; notes={report.notes}"

    best = report.best_crash
    assert best is not None
    # A 64-byte-buffer stdin overflow with NX on gives a control-flow hijack.
    assert best.rip_control is True
    assert best.exploitability == EXPLOITABLE
    assert best.input_path and Path(best.input_path).exists()
    assert "RIP control" in report.next_step or "RIP" in report.next_step


@requires_afl
def test_build_capabilities_reports_mode(tmp_path):
    target = _compile(tmp_path, "c", _CRASH_C, ["-w"]) if shutil.which("gcc") else None
    if target is None:
        pytest.skip("gcc unavailable")
    caps = build_capabilities(str(target))
    assert caps.afl_present is True
    assert caps.mode in ("qemu", "instrumented", "blackbox")
    assert caps.mode_detail
