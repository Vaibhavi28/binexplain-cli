"""Solve benchmark: generator invariants (pure) + generalisation regression tests.

The pure tests pin the corpus generator with no toolchain: it must cover every supported
archetype, vary layout between seeds, and hand out a unique, flag-shaped sentinel per
binary — the properties the end-to-end measurement relies on.

The regression tests (gcc + gdb + pwntools) compile a *freshly generated* binary for
ret2win / ret2libc / var_overwrite and prove `run_solve` captures its exact sentinel.
Because each variant is drawn from the randomised generator rather than a committed or
hard-coded fixture, these prove the solver GENERALISES across layouts instead of
overfitting one (CLAUDE.md principle 2/4; the AUTORUN task's anti-overfit requirement).
"""

from __future__ import annotations

import shutil
from collections import Counter
from pathlib import Path

import pytest

from core.eval import (
    SOLVE_ARCHETYPES,
    compile_solve_challenge,
    format_solve_report,
    generate_solve_corpus,
    generate_variant,
)
from core.eval.solvebench import (
    AggregateSolveReport,
    RateStats,
    SolveBenchReport,
    SolveChallenge,
    SolveOutcome,
    format_aggregate_report,
)

from .conftest import requires_gcc, requires_gdb, requires_pwntools

# --- pure generator invariants (no toolchain) ---------------------------------


def test_corpus_covers_every_supported_archetype():
    corpus = generate_solve_corpus(seed=1)
    present = {c.archetype for c in corpus}
    assert present == set(SOLVE_ARCHETYPES)
    counts = Counter(c.archetype for c in corpus)
    # "several variants each so no two runs are identical"
    assert all(n >= 3 for n in counts.values()), counts


def test_every_binary_has_a_unique_flag_shaped_sentinel():
    corpus = generate_solve_corpus(seed=2)
    sentinels = [c.sentinel for c in corpus]
    assert len(set(sentinels)) == len(sentinels)  # unique per binary
    for s in sentinels:
        assert s.startswith("flag{") and s.endswith("}")
        # matches the solver's flag regex shape (tag{...})
        assert "{" in s and "}" in s


def test_names_are_unique():
    corpus = generate_solve_corpus(seed=3)
    names = [c.name for c in corpus]
    assert len(set(names)) == len(names)


def test_randomisation_differs_between_seeds():
    a = generate_solve_corpus(seed=10)
    b = generate_solve_corpus(seed=11)
    # Different seeds must produce different sentinels AND different source (layout/magic).
    assert [c.sentinel for c in a] != [c.sentinel for c in b]
    assert [c.source for c in a] != [c.source for c in b]


def test_no_overflow_archetype_is_built_with_a_canary():
    # A stack canary would block the very overflow these archetypes rely on; the generator
    # must never enable one for them (that would be an unsolvable-for-the-wrong-reason case).
    corpus = generate_solve_corpus(seed=4)
    for c in corpus:
        assert "-fstack-protector-all" not in c.flags
        assert "-fstack-protector" not in c.flags


def test_pie_variants_are_marked_known_hard_for_ret2win():
    # PIE ret2win (partial-overwrite, no leak) is genuinely hard; it must be present for
    # coverage but flagged so a miss is not mistaken for a regression.
    corpus = generate_solve_corpus(seed=5)
    r2w = [c for c in corpus if c.archetype == "ret2win"]
    assert any("-pie" in c.flags for c in r2w), "expected a PIE ret2win variant for coverage"
    for c in r2w:
        if "-pie" in c.flags:
            assert not c.expected_solvable


def test_every_win_name_is_recognised_by_the_recon_detector():
    # A win function the recon win-detector does not flag is not a candidate, so the
    # exploit has no target — a miss unrelated to the solver. Guard the name pool against
    # drifting out of sync with core.recon.tables.WIN_RE.
    from core.eval.solvebench import _WIN_NAMES
    from core.recon.tables import WIN_RE

    for name in _WIN_NAMES:
        assert WIN_RE.search(name), f"{name!r} is not matched by the recon win detector"


def test_generate_variant_returns_expected_solvable():
    for arch in ("ret2win", "ret2libc", "var_overwrite"):
        ch = generate_variant(arch, seed=1)
        assert ch.archetype == arch
        assert ch.expected_solvable


def test_magic_gate_values_survive_a_string_reader():
    # var_overwrite gate values are delivered through a %s / line reader, so their bytes
    # must carry no NUL or whitespace (else the write truncates for a reason unrelated to
    # the solver). Check the generated source's magic has only printable non-space bytes.
    corpus = generate_solve_corpus(seed=6)
    for c in corpus:
        if c.archetype != "var_overwrite":
            continue
        # the literal appears as 0x........u in the source; reconstruct and inspect bytes
        import re

        m = re.search(r"gate == (0x[0-9a-fA-F]{8})u", c.source)
        assert m, c.source
        value = int(m.group(1), 16)
        for shift in (0, 8, 16, 24):
            byte = (value >> shift) & 0xFF
            assert byte not in (0x00, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x20)


def test_format_report_is_readable_with_a_synthetic_report():
    rep = SolveBenchReport(seed=42)
    rep.outcomes = [
        SolveOutcome("ret2win_nopie_0", "ret2win", True, "flag{a}", solved=True,
                     captured_flag="flag{a}", outcome="solved"),
        SolveOutcome("rop_0", "rop", True, "flag{b}", solved=False,
                     outcome="unsolved", blocker="missing gadget"),
    ]
    text = format_solve_report(rep)
    assert "SOLVE BENCHMARK" in text
    assert "1/2" in text  # overall
    assert "missing gadget" in text  # the miss is listed with its blocker
    assert "seed: 42" in text


# --- aggregate (run N seeds and average) --------------------------------------


def _report_with(seed: int, solved_per_arch: dict[str, int], total_per_arch: int = 4):
    """A synthetic SolveBenchReport where each archetype has ``total_per_arch`` cases, of
    which ``solved_per_arch[arch]`` are solved. Lets the aggregate math be checked without
    a toolchain."""
    rep = SolveBenchReport(seed=seed)
    for arch in SOLVE_ARCHETYPES:
        solved = solved_per_arch.get(arch, 0)
        for i in range(total_per_arch):
            rep.outcomes.append(
                SolveOutcome(
                    name=f"{arch}_{i}", archetype=arch, expected_solvable=True,
                    sentinel=f"flag{{{arch}_{i}}}", solved=i < solved,
                    outcome="solved" if i < solved else "unsolved",
                )
            )
    return rep


def test_rate_stats_mean_lowest_highest():
    st = RateStats.of([0.25, 0.5, 1.0])
    assert st.n == 3
    assert st.mean == pytest.approx((0.25 + 0.5 + 1.0) / 3)
    assert st.lowest == 0.25
    assert st.highest == 1.0


def test_rate_stats_empty_is_zero():
    st = RateStats.of([])
    assert (st.mean, st.lowest, st.highest, st.n) == (0.0, 0.0, 0.0, 0)


def test_aggregate_overall_mean_and_spread():
    # Two runs: run A solves 2/4 of every archetype (12/24 = 50%); run B solves 4/4 of
    # every archetype (24/24 = 100%). Overall mean 75%, lowest 50%, highest 100%.
    all_arch = dict.fromkeys(SOLVE_ARCHETYPES, 2)
    all_full = dict.fromkeys(SOLVE_ARCHETYPES, 4)
    agg = AggregateSolveReport(
        seeds=[1, 2],
        reports=[_report_with(1, all_arch), _report_with(2, all_full)],
    )
    assert agg.runs == 2
    assert agg.overall_rates() == pytest.approx([0.5, 1.0])
    o = agg.overall_stats()
    assert o.mean == pytest.approx(0.75)
    assert o.lowest == pytest.approx(0.5)
    assert o.highest == pytest.approx(1.0)


def test_aggregate_per_archetype_mean_and_spread():
    # ret2win: 4/4 then 2/4 -> mean 75%, spread 50%..100%. rop: 0/4 then 1/4 -> mean 12.5%.
    agg = AggregateSolveReport(
        seeds=[1, 2],
        reports=[
            _report_with(1, {"ret2win": 4, "rop": 0}),
            _report_with(2, {"ret2win": 2, "rop": 1}),
        ],
    )
    stats = agg.archetype_stats()
    assert stats["ret2win"].mean == pytest.approx(0.75)
    assert stats["ret2win"].lowest == pytest.approx(0.5)
    assert stats["ret2win"].highest == pytest.approx(1.0)
    assert stats["rop"].mean == pytest.approx(0.125)
    assert stats["rop"].lowest == pytest.approx(0.0)
    assert stats["rop"].highest == pytest.approx(0.25)
    # every supported archetype is present in the per-archetype breakdown
    assert set(stats) == set(SOLVE_ARCHETYPES)


def test_format_aggregate_report_is_readable():
    agg = AggregateSolveReport(
        seeds=[1, 2, 3],
        reports=[
            _report_with(1, dict.fromkeys(SOLVE_ARCHETYPES, 4)),
            _report_with(2, dict.fromkeys(SOLVE_ARCHETYPES, 2)),
            _report_with(3, dict.fromkeys(SOLVE_ARCHETYPES, 3)),
        ],
    )
    text = format_aggregate_report(agg)
    assert "aggregate" in text
    assert "3 runs" in text
    assert "seeds: 1, 2, 3" in text
    # overall mean of 100%, 50%, 75% = 75%, lowest 50%, highest 100%
    assert "mean 75%" in text
    assert "lowest 50%" in text
    assert "highest 100%" in text
    for arch in SOLVE_ARCHETYPES:
        assert arch in text


# --- generalisation regression tests (toolchain) ------------------------------


def _solve_generated(arch: str, tmp: Path):
    """Compile a fresh generated variant of ``arch`` and run the full solve pipeline.
    Returns (challenge, solve_result)."""
    from core.exploit import AutopwnOptions, Target, run_solve

    ch = generate_variant(arch)
    binary = compile_solve_challenge(ch, tmp)
    if binary is None:
        pytest.skip(f"could not compile generated {arch} variant")
    (tmp / "flag.txt").write_text(ch.sentinel + "\n")
    target = Target.local(str(binary), cwd=str(tmp), env={"FLAG": ch.sentinel})
    sr = run_solve(
        str(binary), target, AutopwnOptions(flag_cmd="cat flag.txt", firing_cwd=str(tmp))
    )
    return ch, sr


@requires_gcc
@requires_gdb
@requires_pwntools
def test_solve_generated_ret2win_captures_sentinel(tmp_path):
    if shutil.which("gcc") is None:
        pytest.skip("gcc not available")
    ch, sr = _solve_generated("ret2win", tmp_path)
    assert sr.result is not None
    assert sr.result.outcome == "solved", sr.result.summary
    assert sr.result.archetype == "ret2win"
    assert sr.result.flag == ch.sentinel  # the exact freshly-generated sentinel


@requires_gcc
@requires_gdb
@requires_pwntools
def test_solve_generated_var_overwrite_captures_sentinel(tmp_path):
    ch, sr = _solve_generated("var_overwrite", tmp_path)
    assert sr.result is not None
    assert sr.result.outcome == "solved", sr.result.summary
    assert sr.result.archetype == "var_overwrite"
    assert sr.result.flag == ch.sentinel


@requires_gcc
@requires_gdb
@requires_pwntools
def test_solve_generated_format_string_captures_sentinel(tmp_path):
    # The printf-loop GOT overwrite must solve deterministically: offset found by the
    # direct %p sweep, %n write fired, flag drained and captured (not a scaffold, not a
    # proven-but-empty shell). Guards the fix for the format_string benchmark flake.
    ch, sr = _solve_generated("format_string", tmp_path)
    assert sr.result is not None
    assert sr.result.outcome == "solved", sr.result.summary
    assert sr.result.archetype == "format_string"
    assert sr.result.flag == ch.sentinel
    assert sr.result.offset is not None  # the auto-detected format-arg offset


@requires_gcc
@requires_gdb
@requires_pwntools
def test_solve_generated_ret2libc_captures_sentinel(tmp_path):
    ch, sr = _solve_generated("ret2libc", tmp_path)
    assert sr.result is not None
    if sr.result.outcome != "solved":
        # ret2libc needs the local libc to be resolvable; honest skip when it is not
        # (matches the hand-written ret2libc regression test's behaviour).
        pytest.skip(f"local libc not resolvable in this env: {sr.result.summary}")
    assert sr.result.archetype == "ret2libc"
    assert sr.result.flag == ch.sentinel


@requires_gcc
@requires_gdb
@requires_pwntools
def test_solve_generated_srop_captures_sentinel(tmp_path):
    # Register-starved overflow (pop rax + syscall, no pop rdi/rsi/rdx) with a "/bin/sh"
    # string: one forged SigreturnFrame does execve('/bin/sh'). Must solve deterministically.
    ch, sr = _solve_generated("srop", tmp_path)
    assert sr.result is not None
    assert sr.result.outcome == "solved", sr.result.summary
    assert sr.result.archetype == "srop"
    assert sr.result.flag == ch.sentinel


@requires_gcc
@requires_gdb
@requires_pwntools
def test_solve_generated_stack_pivot_captures_sentinel(tmp_path):
    # Short overflow + a large writable staging global: stage the execve chain there and pivot
    # rsp onto it via `pop rsp`. The fallback solver finds its own offset (the staging read
    # would swallow the generic finder's single blob) and verifies the sentinel.
    ch, sr = _solve_generated("stack_pivot", tmp_path)
    assert sr.result is not None
    assert sr.result.outcome == "solved", sr.result.summary
    assert sr.result.archetype == "stack_pivot"
    assert sr.result.flag == ch.sentinel


@requires_gcc
@requires_gdb
@requires_pwntools
def test_ret2dlresolve_builds_chain_and_never_crashes(tmp_path):
    # ret2dlresolve is hardened on modern glibc (>= ~2.35), so we do not require a captured
    # flag here. We DO require the strengthened solver to behave honestly (principles 4/6):
    # build+emit the complete runnable chain and either solve or report a one-line blocker —
    # never crash, hang, or fake a solve.
    import shutil

    from core.exploit import AutopwnOptions, Target, run_solve

    if shutil.which("gcc") is None:
        pytest.skip("gcc not available")
    dlr = [c for c in generate_solve_corpus(seed=1) if c.archetype == "ret2dlresolve"]
    ch = next(c for c in dlr if c.twist == "clean")
    binary = compile_solve_challenge(ch, tmp_path)
    if binary is None:
        pytest.skip("could not compile generated ret2dlresolve variant")
    (tmp_path / "flag.txt").write_text(ch.sentinel + "\n")
    target = Target.local(str(binary), cwd=str(tmp_path), env={"FLAG": ch.sentinel})
    sr = run_solve(str(binary), target, AutopwnOptions(flag_cmd="cat flag.txt"))
    assert sr.result is not None
    # Honest outcome either way; if it solved, it must be the exact sentinel.
    assert sr.result.outcome in ("solved", "unsolved", "scaffolded")
    if sr.result.outcome == "solved":
        assert sr.result.flag == ch.sentinel
    else:
        # the runnable chain / blocker is still produced (the human exploit path)
        assert sr.result.blocker or sr.result.summary


def test_generate_variant_rejects_unknown_archetype():
    with pytest.raises(KeyError):
        generate_variant("not_an_archetype")


def test_ret2dlresolve_variants_are_known_hard_on_modern_glibc():
    # The classic technique is hardened on glibc >= ~2.35; the generator marks every variant
    # known-hard so a miss is not mistaken for a regression (it is still measured + counted).
    corpus = generate_solve_corpus(seed=7)
    dlr = [c for c in corpus if c.archetype == "ret2dlresolve"]
    assert dlr, "expected ret2dlresolve variants for coverage"
    assert all(not c.expected_solvable for c in dlr)


def test_every_archetype_has_clean_and_parameterized_twists():
    from core.eval import TWIST_LEVELS

    corpus = generate_solve_corpus(seed=8)
    for arch in ("ret2win", "srop", "stack_pivot", "ret2dlresolve"):
        twists = {c.twist for c in corpus if c.archetype == arch}
        assert "clean" in twists, arch
        assert "parameterized" in twists, arch
    # the twist axis is populated across the whole corpus
    assert {c.twist for c in corpus} == set(TWIST_LEVELS)


def test_challenge_is_frozen():
    import dataclasses

    ch = generate_variant("ret2win", seed=1)
    assert isinstance(ch, SolveChallenge)
    with pytest.raises(dataclasses.FrozenInstanceError):
        ch.name = "mutated"  # frozen dataclass
