"""Phase 1 classification data model.

Pure data, JSON-clean (``dataclasses.asdict`` serializes straight to JSON), mirroring
the Phase 0 recon model. The CLAUDE.md contract is encoded in the shapes:

* a classification is a **hypothesis** with a confidence TIER (not a single label) —
  the output is a ranked SET of these (principle 3);
* every classification pairs its conclusion with concrete **evidence** (each a Phase 0
  fact nailed to an address/value) — principle 2;
* it also states its **unknowns**: what static analysis cannot decide (the offset, the
  libc base, whether the format arg is really attacker-controlled), so confidence is
  honest about what is left to the operator (principle 4);
* the heap family is carried as a flag-only **smell**, never a ranked archetype.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from core.recon.models import Confidence

SCHEMA_VERSION = 1


@dataclass
class Evidence:
    """One concrete fact supporting (or weighing against) a classification.

    ``signal`` is the registry key that produced it; ``detail`` is the human string
    with the address/value baked in, e.g. "win() at 0x401196" or "NX disabled".
    """

    signal: str
    detail: str
    addr: int | None = None
    value: str | None = None


@dataclass
class Classification:
    """A single ranked exploit hypothesis."""

    archetype: str  # stable key, e.g. "ret2win"
    title: str  # display title
    summary: str  # one line: what the path is
    confidence: str = Confidence.LOW.value  # "high" | "medium" | "low"
    score: float = 0.0  # tie-breaker within a tier (supporting-signal weight)
    evidence: list[Evidence] = field(default_factory=list)  # facts that fired FOR it
    unknowns: list[str] = field(default_factory=list)  # what static analysis can't decide
    missing: list[str] = field(default_factory=list)  # signals that would raise confidence


@dataclass
class ClassificationResult:
    """Top-level Phase 1 result: a ranked set plus flag-only smells."""

    schema_version: int = SCHEMA_VERSION
    candidates: list[Classification] = field(default_factory=list)  # ranked, best first
    smells: list[Evidence] = field(default_factory=list)  # low-confidence flags (heap, RWX…)
    notes: list[str] = field(default_factory=list)
