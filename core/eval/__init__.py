"""Phase 2 evaluation harness: labeled corpus + precision/recall + confusion matrix."""

from __future__ import annotations

from .corpus import LABELS, Challenge, builtin_corpus, corpus_by_label
from .harness import CaseResult, EvalRun, predict, run_eval
from .heapbench import (
    HeapBenchReport,
    HeapChallenge,
    format_heap_bench,
    heap_corpus,
    run_heap_bench,
)
from .metrics import EvalMetrics, LabelMetrics, compute_metrics, format_report
from .solvebench import (
    SOLVE_ARCHETYPES,
    TWIST_LEVELS,
    AggregateSolveReport,
    RateStats,
    SolveBenchReport,
    SolveChallenge,
    SolveOutcome,
    compile_solve_challenge,
    format_aggregate_report,
    format_solve_report,
    generate_solve_corpus,
    generate_variant,
    run_aggregate_solve_bench,
    run_solve_bench,
)

__all__ = [
    "run_eval",
    "predict",
    "EvalRun",
    "CaseResult",
    "builtin_corpus",
    "corpus_by_label",
    "Challenge",
    "LABELS",
    "EvalMetrics",
    "LabelMetrics",
    "compute_metrics",
    "format_report",
    # heap detection benchmark (ASSIST-ONLY — precision/recall, NOT a solve rate)
    "HeapBenchReport",
    "HeapChallenge",
    "heap_corpus",
    "run_heap_bench",
    "format_heap_bench",
    # solve benchmark (end-to-end flag capture; separate from classification eval)
    "SOLVE_ARCHETYPES",
    "TWIST_LEVELS",
    "SolveBenchReport",
    "SolveChallenge",
    "SolveOutcome",
    "compile_solve_challenge",
    "format_solve_report",
    "generate_solve_corpus",
    "generate_variant",
    "run_solve_bench",
    # aggregate (run N seeds and average, with the seed-to-seed spread)
    "AggregateSolveReport",
    "RateStats",
    "format_aggregate_report",
    "run_aggregate_solve_bench",
]
