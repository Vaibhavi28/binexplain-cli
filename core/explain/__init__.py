"""Plain-language analyst track (Feature 2): a layman walkthrough of a binary."""

from __future__ import annotations

from .explain import run_explain
from .models import (
    CallOut,
    CodeAnnotation,
    ExplainReport,
    FunctionExplanation,
    MagicConstant,
)

__all__ = [
    "run_explain",
    "ExplainReport",
    "FunctionExplanation",
    "CallOut",
    "CodeAnnotation",
    "MagicConstant",
]
