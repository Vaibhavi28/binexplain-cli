"""Fuzzing-based bug discovery — make the tool FIND crashes, not just classify known ones.

Opt-in and time-budgeted (CLAUDE.md principle 5): fuzzing is slow and probabilistic, so it
never runs on the static hot path. It stands on AFL++ (principle 1) driven in a
source-less, binary-only mode, triages every crash into evidence with an honest
exploitability verdict (principles 2-4), and — when a crash gives instruction-pointer
control — hands off to the existing autopwn chain.

Public API: ``run_fuzz(path, opts) -> FuzzReport`` plus ``FuzzOptions`` and the data model.
"""

from __future__ import annotations

from .fuzz import DEFAULT_BUDGET_S, FuzzOptions, run_fuzz
from .models import Crash, FuzzCapabilities, FuzzReport

__all__ = [
    "run_fuzz",
    "FuzzOptions",
    "DEFAULT_BUDGET_S",
    "FuzzReport",
    "FuzzCapabilities",
    "Crash",
]
