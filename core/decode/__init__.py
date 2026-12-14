"""Phase 4: decode/identify/crack helpers (deterministic, instant, no network)."""

from __future__ import annotations

from .decode import auto_decode, xor_bruteforce
from .identify import crack_hash, identify
from .models import (
    CrackResult,
    DecodeResult,
    DecodeStep,
    HashGuess,
    IdentifyResult,
    XorCandidate,
)

__all__ = [
    "auto_decode",
    "xor_bruteforce",
    "identify",
    "crack_hash",
    "DecodeResult",
    "DecodeStep",
    "XorCandidate",
    "IdentifyResult",
    "HashGuess",
    "CrackResult",
]
