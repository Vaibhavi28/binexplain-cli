"""Plain-language runtime trace — run the target under strace + ltrace and say, in layman
terms, what it did (opened a file, compared a password, ran a command, talked to the network).

CLI-only (it EXECUTES the target; the web product never runs the binary) and OUT of the
static hot path. We wrap the two tracers (CLAUDE.md principle 1 — we do not write a tracer)
and reuse the Phase-3 sandbox for safe, bounded, never-hanging execution. Public API:
``run_trace(path, options) -> TraceReport`` plus ``TraceOptions`` and the data model.
"""

from __future__ import annotations

from .behavior import TraceOptions, run_trace
from .capabilities import probe_tracers
from .models import TraceEvent, TraceReport, TracerRun

__all__ = [
    "run_trace",
    "TraceOptions",
    "TraceReport",
    "TracerRun",
    "TraceEvent",
    "probe_tracers",
]
