"""Phase 4: decode/identify/crack helpers (deterministic, instant, no network)."""

from __future__ import annotations

from .decode import (
    auto_decode,
    base58_decode,
    cipher_candidates,
    detect_key_needed,
    morse_decode,
    xor_bruteforce,
    xor_guess_key,
    xor_multibyte,
)
from .identify import crack_hash, identify
from .models import (
    CipherCandidate,
    CrackResult,
    DecodeResult,
    DecodeStep,
    EncodedFinding,
    HashGuess,
    IdentifyResult,
    KeyNeeded,
    XorCandidate,
)
from .scan import scan_encoded

__all__ = [
    "auto_decode",
    "xor_bruteforce",
    "xor_multibyte",
    "xor_guess_key",
    "cipher_candidates",
    "morse_decode",
    "base58_decode",
    "detect_key_needed",
    "scan_encoded",
    "identify",
    "crack_hash",
    "DecodeResult",
    "DecodeStep",
    "XorCandidate",
    "CipherCandidate",
    "KeyNeeded",
    "EncodedFinding",
    "IdentifyResult",
    "HashGuess",
    "CrackResult",
]
