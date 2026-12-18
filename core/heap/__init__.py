"""Heap bug detection + exploitation assist (Phase 3, ASSIST-ONLY).

Heap exploitation cannot be reliably auto-solved from static code (and often not at all
without live heap grooming), so this package is honest by construction (CLAUDE.md
principles 4 & 6): it DETECTS suspicious heap-misuse sites with concrete evidence, names
the PRIMITIVE each yields and the likely house-of technique from a declarative allocator
model, explains it in plain language with a human exploit path — and never claims a solve.

Public API: ``analyze_heap(path, opts)`` -> :class:`HeapReport`.
"""

from __future__ import annotations

from .allocator import AllocatorModel, model_for
from .heap import HeapOptions, analyze_heap
from .models import (
    BUG_CLASSES,
    HeapBug,
    HeapCallSite,
    HeapDynamic,
    HeapReport,
)

__all__ = [
    "analyze_heap",
    "HeapOptions",
    "HeapReport",
    "HeapBug",
    "HeapCallSite",
    "HeapDynamic",
    "BUG_CLASSES",
    "AllocatorModel",
    "model_for",
]
