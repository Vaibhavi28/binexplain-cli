"""Phase 2 evaluation harness: labeled corpus + precision/recall + confusion matrix."""

from __future__ import annotations

from .corpus import LABELS, Challenge, builtin_corpus, corpus_by_label
from .harness import CaseResult, EvalRun, predict, run_eval
from .metrics import EvalMetrics, LabelMetrics, compute_metrics, format_report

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
]
