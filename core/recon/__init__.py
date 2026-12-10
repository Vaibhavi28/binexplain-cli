"""Phase 0 recon — static, deterministic, instant binary facts.

Public API: ``run_recon`` + ``ReconOptions`` and the ``ReconReport`` data model.
"""

from __future__ import annotations

from .models import (
    Confidence,
    DisasmLine,
    FileFacts,
    Gadget,
    Import,
    InterestingString,
    Protections,
    ReaderCallSite,
    ReconReport,
    Section,
    Symbol,
)
from .recon import ReconOptions, run_recon

__all__ = [
    "run_recon",
    "ReconOptions",
    "ReconReport",
    "FileFacts",
    "Protections",
    "Import",
    "Symbol",
    "Section",
    "InterestingString",
    "Gadget",
    "ReaderCallSite",
    "DisasmLine",
    "Confidence",
]
