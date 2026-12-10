"""Eval harness: compile the labeled corpus, classify each, score against ground truth.

The predicted label is the classifier's TOP-1 archetype, or ``"none"`` if it emits none.
Compilation failures are reported (not silently dropped) so a toolchain gap can't inflate
the score by shrinking the corpus.
"""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from core.archetypes import classify
from core.recon import ReconOptions, run_recon

from .corpus import Challenge, builtin_corpus
from .metrics import EvalMetrics, compute_metrics

# The corpus is offline analysis, not the hot path: allow disasm on everything.
_EVAL_OPTS = ReconOptions(disasm=True, disasm_max_bytes=64 * 1024 * 1024)


@dataclass
class CaseResult:
    name: str
    actual: str
    predicted: str
    confidence: str | None
    top_candidates: list[str] = field(default_factory=list)


@dataclass
class EvalRun:
    labels: list[str]
    cases: list[CaseResult] = field(default_factory=list)
    metrics: EvalMetrics | None = None
    compile_failures: list[str] = field(default_factory=list)


def _compile(ch: Challenge, out_dir: Path) -> Path | None:
    src = out_dir / f"{ch.name}.c"
    out = out_dir / ch.name
    src.write_text(ch.source)
    proc = subprocess.run(  # trusted gcc on our own corpus source (see ruff per-file-ignore)
        ["gcc", str(src), "-o", str(out), *ch.flags],
        capture_output=True,
        timeout=60,
        check=False,
    )
    return out if proc.returncode == 0 and out.exists() else None


def predict(binary_path: str) -> CaseResult | None:
    """Recon + classify one binary; return its top-1 prediction (or None on error)."""
    report = run_recon(binary_path, _EVAL_OPTS)
    result = classify(report)
    if result.candidates:
        top = result.candidates[0]
        return CaseResult(
            name="",
            actual="",
            predicted=top.archetype,
            confidence=top.confidence,
            top_candidates=[c.archetype for c in result.candidates[:3]],
        )
    return CaseResult(name="", actual="", predicted="none", confidence=None)


def run_eval(out_dir: Path, corpus: list[Challenge] | None = None) -> EvalRun:
    """Compile every challenge into ``out_dir``, classify, and score."""
    if shutil.which("gcc") is None:
        raise RuntimeError("gcc is required to build the eval corpus")
    corpus = corpus if corpus is not None else builtin_corpus()
    out_dir.mkdir(parents=True, exist_ok=True)

    from .corpus import LABELS

    run = EvalRun(labels=list(LABELS))
    pairs: list[tuple[str, str]] = []
    for ch in corpus:
        binary = _compile(ch, out_dir)
        if binary is None:
            run.compile_failures.append(ch.name)
            continue
        case = predict(str(binary))
        case.name = ch.name
        case.actual = ch.label
        run.cases.append(case)
        pairs.append((ch.label, case.predicted))

    run.metrics = compute_metrics(pairs, run.labels)
    return run
