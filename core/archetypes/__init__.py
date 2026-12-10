"""Phase 1 archetype classification — declarative exploit-path detectors.

Public API: ``classify(report)`` turns Phase 0 facts into a ranked set of exploit
hypotheses, each with evidence, a confidence tier, and explicit unknowns.
"""

from __future__ import annotations

from .classify import classify
from .models import Classification, ClassificationResult, Evidence
from .specs import BUILTIN_SPECS, ArchetypeSpec

__all__ = [
    "classify",
    "ClassificationResult",
    "Classification",
    "Evidence",
    "ArchetypeSpec",
    "BUILTIN_SPECS",
]
