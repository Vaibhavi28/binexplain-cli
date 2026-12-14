"""Phase 4 decode/identify data model.

Pure data, JSON-clean. The ``decode`` command auto-detects and peels common CTF encodings
(base64, hex, URL, rot13, gzip/zlib, single-byte XOR), chaining where the next layer is
obvious; ``identify`` names likely hash types, the file type (by magic bytes), and which
encodings a blob carries. Deterministic and instant — this is hot-path-friendly work, no
network, no LLM (CLAUDE.md principle 5).

Everything is a labelled hypothesis with a confidence where it matters (principle 3): "this
*looks like* base64", "length 32 hex ⇒ MD5 / NTLM (ambiguous)". We never assert a single
answer when the evidence underdetermines it.
"""

from __future__ import annotations

from dataclasses import dataclass, field

SCHEMA_VERSION = 1


@dataclass
class DecodeStep:
    """One decode layer that was applied, in order."""

    codec: str  # "base64" | "hex" | "url" | "rot13" | "gzip" | "zlib"
    reason: str  # why we thought this layer applied
    preview: str  # printable preview of this layer's output


@dataclass
class XorCandidate:
    """A single-byte-XOR brute result worth a human's eye."""

    key: int  # 0..255
    score: float  # english/printability score
    preview: str


@dataclass
class DecodeResult:
    """The outcome of auto-decoding one blob."""

    original: str
    steps: list[DecodeStep] = field(default_factory=list)
    final_text: str | None = None  # the decoded text, if it is printable
    final_hex: str = ""  # the final bytes, hex (always present)
    printable: bool = False
    xor_candidates: list[XorCandidate] = field(default_factory=list)  # if nothing else fit
    suggestions: list[str] = field(default_factory=list)  # plain-English next steps
    notes: list[str] = field(default_factory=list)


@dataclass
class HashGuess:
    name: str  # "MD5"
    bits: int | None = None
    confidence: str = "medium"  # high | medium | low
    note: str = ""


@dataclass
class IdentifyResult:
    """What a blob might be: hash, file type, and the encodings it carries."""

    source: str  # "<string>" or a file path
    length: int = 0
    is_file: bool = False
    printable: bool = False
    encodings_present: list[str] = field(default_factory=list)  # "base64" | "hex" | "url" | ...
    hash_guesses: list[HashGuess] = field(default_factory=list)
    file_type: str | None = None  # from magic bytes
    magic_detail: str | None = None
    notes: list[str] = field(default_factory=list)


@dataclass
class CrackResult:
    """Outcome of a trivial wordlist crack against a hash."""

    attempted: bool = False
    algorithm: str | None = None  # the hash algo we matched against
    plaintext: str | None = None  # recovered word, if any
    words_tried: int = 0
    note: str = ""
