"""Attach the plain-language payload to each detected heap bug.

Detection (``detect.py``) says WHERE and WHAT; this layer says what it MEANS and what to
DO — pulling the primitive, the likely house-of technique, the honest hardening note, and
the human exploit path from the declarative allocator model (``allocator.py``). Kept
separate so detection stays a pure dataflow pass and the narrative lives in one place.
"""

from __future__ import annotations

from .allocator import model_for
from .models import HeapBug


def enrich(bug: HeapBug, glibc_version: str | None) -> HeapBug:
    """Fill a bug's primitive/technique/explanation/exploit_path from the allocator model."""
    model = model_for(bug.bug_class, glibc_version)
    if model is None:
        return bug
    bug.primitive = model.primitive
    bug.technique = model.technique
    bug.hardening = model.hardening
    bug.explanation = model.explanation
    bug.exploit_path = list(model.exploit_path)
    # Per-bug unknowns (the straight-line caveat) first, then the class-level ones.
    bug.unknowns = [
        "static straight-line analysis: no branch/loop/alias modeling, intra-function only",
        *model.unknowns,
    ]
    return bug


# Confidence ordering for ranking bugs best-first (heap never reaches "fact").
_CONF_RANK = {"high": 3, "medium": 2, "low": 1}


def rank_bugs(bugs: list[HeapBug]) -> list[HeapBug]:
    """Rank by confidence tier desc, then by address for stability."""
    return sorted(
        bugs,
        key=lambda b: (-_CONF_RANK.get(b.confidence, 0), b.vaddr if b.vaddr is not None else 0),
    )
