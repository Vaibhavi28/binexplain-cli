"""Precision/recall and a confusion matrix over classifier predictions.

Everything is computed from (ground-truth label, predicted label) pairs. The predicted
label is the classifier's TOP-1 archetype, or ``"none"`` when it emits no candidate —
so a hardened binary with no archetype is a correct ``none`` prediction, and a missed
vuln is a ``none`` error, both visible in the matrix.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class LabelMetrics:
    label: str
    support: int  # ground-truth count
    tp: int = 0
    fp: int = 0
    fn: int = 0

    @property
    def precision(self) -> float:
        d = self.tp + self.fp
        return self.tp / d if d else 0.0

    @property
    def recall(self) -> float:
        d = self.tp + self.fn
        return self.tp / d if d else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) else 0.0


@dataclass
class EvalMetrics:
    labels: list[str]
    per_label: dict[str, LabelMetrics] = field(default_factory=dict)
    # confusion[actual][predicted] = count
    confusion: dict[str, dict[str, int]] = field(default_factory=dict)
    total: int = 0
    correct: int = 0

    @property
    def accuracy(self) -> float:
        return self.correct / self.total if self.total else 0.0

    @property
    def macro_f1(self) -> float:
        if not self.per_label:
            return 0.0
        return sum(m.f1 for m in self.per_label.values()) / len(self.per_label)


def compute_metrics(pairs: list[tuple[str, str]], labels: list[str]) -> EvalMetrics:
    """``pairs`` is a list of (actual_label, predicted_label)."""
    m = EvalMetrics(labels=list(labels))
    m.per_label = {ll: LabelMetrics(label=ll, support=0) for ll in labels}
    m.confusion = {a: dict.fromkeys(labels, 0) for a in labels}

    for actual, predicted in pairs:
        m.total += 1
        m.per_label[actual].support += 1
        # defend against a predicted label outside the known set
        if predicted not in m.confusion[actual]:
            m.confusion[actual][predicted] = 0
        m.confusion[actual][predicted] += 1
        if actual == predicted:
            m.correct += 1
            m.per_label[actual].tp += 1
        else:
            m.per_label[actual].fn += 1
            if predicted in m.per_label:
                m.per_label[predicted].fp += 1
    return m


def format_report(m: EvalMetrics) -> str:
    """A plain-text metrics report + confusion matrix (for CLI and PR bodies)."""
    lines: list[str] = []
    lines.append(f"corpus: {m.total} binaries   top-1 accuracy: {m.accuracy:.1%}   "
                 f"macro-F1: {m.macro_f1:.3f}")
    lines.append("")
    lines.append(f"{'label':<16}{'support':>8}{'prec':>8}{'recall':>8}{'f1':>8}")
    lines.append("-" * 48)
    for ll in m.labels:
        lm = m.per_label[ll]
        if lm.support == 0 and lm.fp == 0:
            continue
        lines.append(
            f"{ll:<16}{lm.support:>8}{lm.precision:>8.2f}{lm.recall:>8.2f}{lm.f1:>8.2f}"
        )
    lines.append("")
    lines.append(_confusion_table(m))
    return "\n".join(lines)


def _abbr(label: str) -> str:
    return {
        "ret2win": "r2w",
        "ret2shellcode": "sh",
        "ret2libc": "r2l",
        "rop": "rop",
        "srop": "srop",
        "format_string": "fmt",
        "canary_leak": "can",
        "ret2dlresolve": "dlr",
        "none": "none",
    }.get(label, label[:4])


def _confusion_table(m: EvalMetrics) -> str:
    cols = m.labels
    head = "actual \\ pred ".ljust(16) + "".join(f"{_abbr(c):>6}" for c in cols)
    rows = [head, "-" * len(head)]
    for a in cols:
        if m.per_label[a].support == 0:
            continue
        cells = "".join(f"{m.confusion[a].get(p, 0):>6}" for p in cols)
        rows.append(f"{a:<16}{cells}")
    return "\n".join(rows)
