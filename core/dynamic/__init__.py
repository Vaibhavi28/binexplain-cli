"""Phase 3 dynamic analysis — sandboxed execution, crash tracing, win-function
redirect probing, and a symbolic (angr) leak-finder.

CLI-only (the web product never executes the target) and explicitly OUT of the static
hot path. Public API: ``run_dynamic(report) -> DynamicReport`` plus ``DynamicOptions``
and the data model. Capabilities are probed, never assumed.
"""

from __future__ import annotations

from .capabilities import probe_dynamic_capabilities
from .dynamic import DynamicOptions, run_dynamic
from .models import (
    CrashTrace,
    DynamicCapabilities,
    DynamicReport,
    LeakFinding,
    RunOutcome,
    WinProbe,
)

__all__ = [
    "run_dynamic",
    "DynamicOptions",
    "DynamicReport",
    "DynamicCapabilities",
    "RunOutcome",
    "CrashTrace",
    "WinProbe",
    "LeakFinding",
    "probe_dynamic_capabilities",
]
