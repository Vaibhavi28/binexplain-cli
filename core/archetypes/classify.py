"""Classification engine: run the declarative specs over a Phase 0 report.

Interprets ``BUILTIN_SPECS`` (plus any user-supplied specs) against the facts produced
by ``signals.evaluate`` and emits a **ranked set** of :class:`Classification` hypotheses
— never a single label (CLAUDE.md principle 3). The heap family is reported only as a
flag-only smell, never as a ranked archetype (principle 1 / Phase 1 rule).

Ranking: by confidence tier (fact > high > medium > low), then by score (weight of the
supporting signals that fired), then by name for stability.
"""

from __future__ import annotations

from core.recon.models import Confidence, ReconReport

from .models import Classification, ClassificationResult, Evidence
from .signals import evaluate
from .specs import BUILTIN_SPECS, ArchetypeSpec

# Signals surfaced as flag-only smells rather than archetypes.
_SMELL_SIGNALS = ("heap_use", "rwx_section")

_TIER_ORDER = (Confidence.HIGH, Confidence.MEDIUM, Confidence.LOW)


def _promote(conf: Confidence) -> Confidence:
    idx = _TIER_ORDER.index(conf) if conf in _TIER_ORDER else len(_TIER_ORDER) - 1
    return _TIER_ORDER[max(0, idx - 1)]


def _classify_one(spec: ArchetypeSpec, facts: dict[str, Evidence]) -> Classification | None:
    # Required signals gate the archetype entirely.
    if not all(k in facts for k in spec.required):
        return None
    # Any negating signal suppresses it (preconditions are wrong).
    if any(k in facts for k in spec.negating):
        return None

    supporting_hit = [k for k in spec.supporting if k in facts]
    missing = [k for k in spec.supporting if k not in facts]

    conf = spec.base_conf
    if spec.promote_if and all(k in facts for k in spec.promote_if):
        conf = _promote(conf)

    evidence = [facts[k] for k in spec.required]
    evidence += [facts[k] for k in supporting_hit]

    # score: required are implicit; supporting each add weight, promotion adds a bump.
    score = float(len(supporting_hit))
    if spec.promote_if and all(k in facts for k in spec.promote_if):
        score += 0.5

    return Classification(
        archetype=spec.name,
        title=spec.title,
        summary=spec.summary,
        confidence=conf.value,
        score=score,
        evidence=evidence,
        unknowns=list(spec.unknowns),
        missing=missing,
    )


def classify(
    report: ReconReport, specs: list[ArchetypeSpec] | None = None
) -> ClassificationResult:
    """Return a ranked set of exploit hypotheses for ``report``."""
    result = ClassificationResult()

    # Classification needs recognized-binary facts; degrade cleanly otherwise.
    if report.file is None or report.file.bintype is None:
        result.notes.append("no classification: input is not a recognized executable")
        return result

    facts = evaluate(report)

    # Keep each spec's priority alongside its classification for ranking only
    # (priority is a detector property, not a per-result fact, so it is not serialized).
    scored: list[tuple[ArchetypeSpec, Classification]] = []
    for spec in specs if specs is not None else BUILTIN_SPECS:
        c = _classify_one(spec, facts)
        if c is not None:
            scored.append((spec, c))

    # Rank: confidence tier desc, then priority desc, then score desc, name asc.
    scored.sort(
        key=lambda sc: (
            -Confidence(sc[1].confidence).rank,
            -sc[0].priority,
            -sc[1].score,
            sc[1].archetype,
        )
    )
    result.candidates = [c for _, c in scored]

    for key in _SMELL_SIGNALS:
        if key in facts:
            result.smells.append(facts[key])

    if not result.candidates:
        result.notes.append(
            "no high-confidence archetype matched; see Phase 0 facts and smells"
        )
    return result
