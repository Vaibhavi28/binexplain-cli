"""Phase 6: interactive REPL session + ghost-text (Feature 4)."""

from __future__ import annotations

from .session import ReplResult, ReplSession, dispatch, suggest_next

__all__ = ["ReplSession", "ReplResult", "dispatch", "suggest_next"]
