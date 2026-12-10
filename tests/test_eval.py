"""Phase 2 eval harness.

Pure tests pin the metrics math and corpus shape (fast, no toolchain). The end-to-end
test compiles the whole labeled corpus and scores the classifier against ground truth
— the labels come from the corpus (how each binary is built), never from the classifier.
It prints the full confusion matrix (visible under ``pytest -s``).
"""

from __future__ import annotations

from core.eval import (
    LABELS,
    builtin_corpus,
    compute_metrics,
    corpus_by_label,
    format_report,
    run_eval,
)

from .conftest import requires_gcc

# --- pure: metrics math --------------------------------------------------------


def test_metrics_perfect():
    pairs = [("ret2win", "ret2win"), ("rop", "rop"), ("none", "none")]
    m = compute_metrics(pairs, list(LABELS))
    assert m.accuracy == 1.0
    assert m.per_label["ret2win"].precision == 1.0
    assert m.per_label["ret2win"].recall == 1.0


def test_metrics_confusion_and_pr():
    # two ret2win (one misread as ret2libc), one ret2libc correct
    pairs = [
        ("ret2win", "ret2win"),
        ("ret2win", "ret2libc"),
        ("ret2libc", "ret2libc"),
    ]
    m = compute_metrics(pairs, list(LABELS))
    assert m.correct == 2 and m.total == 3
    # ret2win: 1 tp, 1 fn -> recall 0.5, precision 1.0
    assert m.per_label["ret2win"].recall == 0.5
    assert m.per_label["ret2win"].precision == 1.0
    # ret2libc: 1 tp, 1 fp (the misread ret2win) -> precision 0.5, recall 1.0
    assert m.per_label["ret2libc"].precision == 0.5
    assert m.per_label["ret2libc"].recall == 1.0
    assert m.confusion["ret2win"]["ret2libc"] == 1
    assert "confusion" not in format_report(m).lower()  # it's a table, header differs
    assert "r2w" in format_report(m)  # matrix rendered


# --- pure: corpus shape --------------------------------------------------------


def test_corpus_is_large_and_well_formed():
    corpus = builtin_corpus()
    assert 50 <= len(corpus) <= 70, "spec asks for 50-60+ labeled binaries"
    names = [c.name for c in corpus]
    assert len(names) == len(set(names)), "challenge names must be unique"
    for c in corpus:
        assert c.label in LABELS
        assert c.source.strip() and c.flags


def test_every_predictable_label_has_samples():
    counts = corpus_by_label()
    for label in LABELS:
        assert counts.get(label, 0) >= 3, f"{label} needs enough samples for P/R"


# --- end-to-end: compile + classify + score -----------------------------------


@requires_gcc
def test_eval_corpus_accuracy(tmp_path, capsys):
    run = run_eval(tmp_path)
    m = run.metrics

    # toolchain sanity: a compile gap must not silently shrink the corpus
    assert not run.compile_failures, f"compile failures: {run.compile_failures}"
    assert m.total == len(builtin_corpus())

    # print the report so `pytest -s` shows the confusion matrix
    with capsys.disabled():
        print("\n" + format_report(m))

    # honest, non-brittle bars (the corpus is canonical; see PR for scope caveats)
    assert m.accuracy >= 0.85, f"top-1 accuracy {m.accuracy:.2%} below floor"
    assert m.macro_f1 >= 0.85
    # the decisive, high-confidence classes must be caught every time
    assert m.per_label["ret2win"].recall == 1.0
    assert m.per_label["ret2shellcode"].recall == 1.0
    assert m.per_label["none"].recall == 1.0
    # and no hardened "none" binary is cried wolf as an exploit
    assert m.per_label["none"].precision == 1.0
