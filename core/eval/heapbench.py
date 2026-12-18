"""Heap-detection benchmark — ASSIST-ONLY, deliberately SEPARATE from the solve rate.

The solve benchmark (``solvebench.py``) measures end-to-end flag capture. Heap bugs are
NOT auto-solved (CLAUDE.md principles 4 & 6), so counting them in that rate would be
dishonest. This benchmark asks the only fair question for an assist-only feature: **does
the detector find the bug class that is really there, without crying wolf on safe code?** —
i.e. per-class precision / recall of DETECTION, never a solve rate.

Ground truth lives here, in how each program is written (like ``corpus.py``): a program
built with a double free is labelled ``double_free`` regardless of what the detector says.
Control programs carry an empty label set, so any finding on them is a false positive.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from core.heap import BUG_CLASSES, analyze_heap

# Each challenge's flags: no-PIE, no canary, warnings off — a textbook CTF heap target.
_FLAGS = ("-fno-stack-protector", "-no-pie", "-w")
_HDR = "#include <stdio.h>\n#include <stdlib.h>\n#include <unistd.h>\n#include <string.h>\n"


@dataclass(frozen=True)
class HeapChallenge:
    """One heap program with KNOWN bug classes (its ground-truth label set)."""

    name: str
    source: str
    expected: frozenset[str]  # bug classes the program really contains ({} => control)


def _c(body: str) -> str:
    return _HDR + body


def heap_corpus() -> list[HeapChallenge]:
    """The labelled heap corpus: UAF + double-free (+ overflow) variants, and controls."""
    out: list[HeapChallenge] = []

    # --- use-after-free variants ---
    out.append(HeapChallenge(
        "uaf_read_printf",
        _c("void vuln(void){ char *p=malloc(64); read(0,p,64); free(p); printf(\"%s\",p); }\n"
           "int main(){ vuln(); return 0; }\n"),
        frozenset({"use_after_free"}),
    ))
    out.append(HeapChallenge(
        "uaf_write_after_free",
        _c("void vuln(void){ char *p=malloc(48); free(p); read(0,p,48); }\n"
           "int main(){ vuln(); return 0; }\n"),
        frozenset({"use_after_free"}),
    ))
    out.append(HeapChallenge(
        "uaf_puts",
        _c("void vuln(void){ char *p=malloc(32); strcpy(p,\"hi\"); free(p); puts(p); }\n"
           "int main(){ vuln(); return 0; }\n"),
        frozenset({"use_after_free"}),
    ))

    # --- double-free variants ---
    out.append(HeapChallenge(
        "df_consecutive",
        _c("void vuln(void){ char *p=malloc(32); free(p); free(p); }\n"
           "int main(){ vuln(); return 0; }\n"),
        frozenset({"double_free"}),
    ))
    out.append(HeapChallenge(
        "df_spaced",
        _c("void vuln(void){ char *p=malloc(100); read(0,p,100); free(p); "
           "puts(\"x\"); free(p); }\n"
           "int main(){ vuln(); return 0; }\n"),
        # a use (puts) of the freed pointer sits between the two frees -> UAF is also real
        frozenset({"double_free", "use_after_free"}),
    ))

    # --- heap-overflow variants ---
    out.append(HeapChallenge(
        "ovf_read_past",
        _c("void vuln(void){ char *b=malloc(16); read(0,b,128); }\n"
           "int main(){ vuln(); return 0; }\n"),
        frozenset({"heap_overflow"}),
    ))
    out.append(HeapChallenge(
        "ovf_fgets_past",
        _c("void vuln(void){ char *b=malloc(32); fgets(b,200,stdin); }\n"
           "int main(){ vuln(); return 0; }\n"),
        frozenset({"heap_overflow"}),
    ))

    # --- controls (NO heap bug — any finding here is a false positive) ---
    out.append(HeapChallenge(
        "ctl_free_null",
        _c("void vuln(void){ char *p=malloc(64); read(0,p,64); free(p); p=NULL; }\n"
           "int main(){ vuln(); return 0; }\n"),
        frozenset(),
    ))
    out.append(HeapChallenge(
        "ctl_bounded",
        _c("void vuln(void){ char *b=malloc(128); read(0,b,100); printf(\"%s\",b); free(b); }\n"
           "int main(){ vuln(); return 0; }\n"),
        frozenset(),
    ))
    out.append(HeapChallenge(
        "ctl_reuse",
        _c("void vuln(void){ char *q=malloc(32); read(0,q,16); q=malloc(64); "
           "read(0,q,32); free(q); }\n"
           "int main(){ vuln(); return 0; }\n"),
        frozenset(),
    ))
    out.append(HeapChallenge(
        "ctl_no_heap",
        _c("int main(){ char b[64]; read(0,b,60); puts(b); return 0; }\n"),
        frozenset(),
    ))
    return out


@dataclass
class HeapCaseResult:
    name: str
    expected: frozenset[str]
    detected: frozenset[str]
    bugs: int

    @property
    def true_positives(self) -> set[str]:
        return set(self.expected & self.detected)

    @property
    def false_positives(self) -> set[str]:
        return set(self.detected - self.expected)

    @property
    def missed(self) -> set[str]:
        return set(self.expected - self.detected)


@dataclass
class HeapClassMetric:
    bug_class: str
    tp: int = 0  # detected where the class is truly present
    fp: int = 0  # detected where it is not (false alarm)
    fn: int = 0  # present but not detected (miss)

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if (self.tp + self.fp) else 1.0

    @property
    def recall(self) -> float:
        return self.tp / (self.tp + self.fn) if (self.tp + self.fn) else 1.0


@dataclass
class HeapBenchReport:
    assist_only: bool = True  # load-bearing: NOT part of the solve rate
    cases: list[HeapCaseResult] = field(default_factory=list)
    per_class: dict[str, HeapClassMetric] = field(default_factory=dict)
    compile_failures: list[str] = field(default_factory=list)

    @property
    def total_false_positives(self) -> int:
        return sum(len(c.false_positives) for c in self.cases)

    @property
    def total_missed(self) -> int:
        return sum(len(c.missed) for c in self.cases)


def _compile(ch: HeapChallenge, out_dir: Path) -> Path | None:
    src = out_dir / f"{ch.name}.c"
    out = out_dir / ch.name
    src.write_text(ch.source)
    proc = subprocess.run(  # trusted gcc on our own corpus source (see ruff per-file-ignore)
        ["gcc", str(src), "-o", str(out), *_FLAGS],
        capture_output=True, timeout=60, check=False,
    )
    return out if proc.returncode == 0 and out.exists() else None


def run_heap_bench(
    out_dir: Path | None = None, corpus: list[HeapChallenge] | None = None
) -> HeapBenchReport:
    """Compile the heap corpus, run detection, and score per-class precision/recall."""
    if shutil.which("gcc") is None:
        raise RuntimeError("gcc is required to build the heap corpus")
    tmp = out_dir or Path(tempfile.mkdtemp(prefix="binexplain-heapbench-"))
    tmp.mkdir(parents=True, exist_ok=True)
    corpus = corpus if corpus is not None else heap_corpus()

    report = HeapBenchReport()
    report.per_class = {bc: HeapClassMetric(bc) for bc in BUG_CLASSES}

    for ch in corpus:
        binary = _compile(ch, tmp)
        if binary is None:
            report.compile_failures.append(ch.name)
            continue
        result = analyze_heap(str(binary))
        detected = frozenset(b.bug_class for b in result.bugs)
        case = HeapCaseResult(ch.name, ch.expected, detected, len(result.bugs))
        report.cases.append(case)
        for bc in BUG_CLASSES:
            m = report.per_class[bc]
            present, found = bc in ch.expected, bc in detected
            if present and found:
                m.tp += 1
            elif present and not found:
                m.fn += 1
            elif found and not present:
                m.fp += 1
    return report


def format_heap_bench(report: HeapBenchReport) -> str:
    """Plain-text detection report, clearly flagged assist-only / not a solve rate."""
    lines: list[str] = []
    lines.append("HEAP DETECTION BENCHMARK — ASSIST-ONLY (NOT counted in the solve rate)")
    lines.append(
        "heap exploitation is never auto-solved; this scores DETECTION precision/recall only"
    )
    lines.append("")
    lines.append(f"{'bug class':<20}{'precision':>11}{'recall':>9}{'tp':>5}{'fp':>5}{'fn':>5}")
    lines.append("-" * 55)
    # Dangling pointer is a precursor-only class (no positive cases in this corpus); skip
    # it in the headline unless it produced a false positive.
    for bc in ("use_after_free", "double_free", "heap_overflow"):
        m = report.per_class[bc]
        lines.append(
            f"{bc:<20}{m.precision:>10.0%}{m.recall:>9.0%}{m.tp:>5}{m.fp:>5}{m.fn:>5}"
        )
    dp = report.per_class["dangling_pointer"]
    if dp.fp:
        lines.append(f"{'dangling_pointer':<20}{'':>10} {'':>9}{dp.tp:>5}{dp.fp:>5}{dp.fn:>5}")
    lines.append("")
    lines.append(
        f"false positives on controls: {report.total_false_positives}   "
        f"missed bugs: {report.total_missed}"
    )
    if report.compile_failures:
        lines.append(f"compile failures: {', '.join(report.compile_failures)}")
    return "\n".join(lines)
