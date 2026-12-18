"""Heap-analysis orchestrator — the single entry point, mirroring ``run_recon``.

``analyze_heap`` is **total**: it never raises on a well-formed call. A backend that cannot
disassemble, a binary with no allocator use, or a missing dynamic capability each degrade to
an honest note, and the report is always valid with a human next-step (CLAUDE.md principle 6,
the never-fail floor). Heap is ALWAYS assist-only — ``HeapReport.assist_only`` is hard-wired
True and the report never claims an auto-solve (principle 4).

Static by default (does NOT run the target). Dynamic corroboration — running the binary so
glibc's own heap detector can fire — is opt-in (``dynamic=True``), out of the hot path.
"""

from __future__ import annotations

import platform
from dataclasses import dataclass

from core.engines.base import EngineUnavailable
from core.engines.rizin import open_engine

from .detect import detect_heap_bugs
from .dynamic import corroborate
from .explain import enrich, rank_bugs
from .models import HeapReport


@dataclass
class HeapOptions:
    prefer_engine: str | None = None
    dynamic: bool = False  # opt-in: run the target so glibc's heap detector can corroborate
    dynamic_timeout_s: float = 5.0
    stdin_data: bytes = b""


def _host_glibc() -> str | None:
    try:
        lib, ver = platform.libc_ver()
        if lib == "glibc" and ver:
            return ver
    except Exception:
        pass
    return None


def analyze_heap(path: str, opts: HeapOptions | None = None) -> HeapReport:
    """Detect heap-bug patterns in ``path`` and explain the primitive each yields."""
    opts = opts or HeapOptions()
    report = HeapReport(glibc_version=_host_glibc())

    try:
        with open_engine(path, prefer=opts.prefer_engine) as eng:
            report.engine = eng.name
            if getattr(eng, "name", "") == "rz-bin" or not eng.analyze():
                report.notes.append(
                    "heap detection needs code analysis (rzpipe); the rz-bin fallback "
                    "cannot disassemble — install 'pip install rzpipe' for heap findings"
                )
            else:
                report.analyzed = True
                functions = eng.functions()
                sites, bugs = detect_heap_bugs(eng, functions)
                report.call_sites = sites
                report.bugs = rank_bugs(
                    [enrich(b, report.glibc_version) for b in bugs]
                )
    except EngineUnavailable as exc:
        report.engine = "none"
        report.notes.append(
            f"no analysis engine available ({exc}); install the rizin package or rzpipe"
        )
        return report
    except Exception as exc:  # orchestrator is total — one failure must not sink the report
        report.notes.append(f"heap analysis degraded ({exc.__class__.__name__}); partial facts")

    _add_floor_notes(report)

    if opts.dynamic:
        report.dynamic = corroborate(
            path, stdin_data=opts.stdin_data, timeout_s=opts.dynamic_timeout_s
        )
        _reconcile_dynamic(report)

    return report


def _add_floor_notes(report: HeapReport) -> None:
    """The never-fail floor: always leave the user with something honest and useful."""
    if report.analyzed and not report.call_sites:
        report.notes.append(
            "no heap allocator calls (malloc/free/…) found — this binary is unlikely to be "
            "a heap challenge; see the recon facts and archetype hypotheses instead"
        )
    elif report.analyzed and not report.bugs:
        report.notes.append(
            "heap is used but no straight-line misuse pattern matched. This pass is "
            "intra-function and does not model menu-driven flow — if this is a heap pwn, "
            "inspect the alloc/free/use across handlers by hand (and try --dynamic)"
        )
    if report.bugs:
        report.notes.append(
            "ASSIST-ONLY: heap exploitation is not auto-solved. Each finding names the "
            "primitive and the likely technique; you drive the house-of from there"
        )


def _reconcile_dynamic(report: HeapReport) -> None:
    """Promote a static finding's confidence when the runtime corroborated its class."""
    dyn = report.dynamic
    if dyn is None or dyn.confirms is None:
        return
    for bug in report.bugs:
        if bug.bug_class == dyn.confirms and bug.confidence != "high":
            bug.confidence = "high"
    report.bugs = rank_bugs(report.bugs)
