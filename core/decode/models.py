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

    codec: str  # "base64" | "base32" | "hex" | "url" | "rot13" | "gzip" | "xz" | ...
    reason: str  # why we thought this layer applied
    preview: str  # printable preview of this layer's output
    equivalent: str | None = None  # equivalent Linux one-liner, when a clean one exists


@dataclass
class XorCandidate:
    """A single-byte-XOR brute result worth a human's eye."""

    key: int  # 0..255
    score: float  # english/printability score
    preview: str


@dataclass
class CipherCandidate:
    """A ranked classical-cipher brute result (rot-N, Atbash, ROT47, A1Z26, Morse).

    These are bijections/transposition over text, so they "apply" to anything — we never
    silently chain them; we rank by readability and show the human the best few.
    """

    cipher: str  # "rot5" | "atbash" | "rot47" | "a1z26" | "morse" | ...
    score: float  # english/readability score
    preview: str
    equivalent: str | None = None  # equivalent Linux one-liner, when a clean one exists


@dataclass
class KeyNeeded:
    """A blob that is recognisably a keyed/crypto artifact — named, never fake-decoded."""

    kind: str  # "JWT" | "PGP block" | "ciphertext" | ...
    note: str  # plain-English: what it is and that a key/secret is required
    preview: str = ""


@dataclass
class DecodeResult:
    """The outcome of auto-decoding one blob."""

    original: str
    steps: list[DecodeStep] = field(default_factory=list)
    final_text: str | None = None  # the decoded text, if it is printable
    final_hex: str = ""  # the final bytes, hex (always present)
    printable: bool = False
    xor_candidates: list[XorCandidate] = field(default_factory=list)  # if nothing else fit
    cipher_candidates: list[CipherCandidate] = field(default_factory=list)  # classical brute
    key_needed: KeyNeeded | None = None  # a keyed artifact (JWT/PGP/…) — named, not decoded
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
class EncodedFinding:
    """A string inside a binary that looks encoded/encrypted — surfaced during recon/explain.

    Evidence-specific (CLAUDE.md principle 2): the probable encoding, the string, its
    address, and the exact command to decode it. ``decoded_preview`` is filled only when we
    could peel it confidently; ``needs_key`` marks a keyed artifact we refuse to fake-decode.
    """

    value: str  # the (possibly truncated) string as found
    encoding: str  # "base64" | "base32" | "hex" | "morse" | "high-entropy" | "JWT" | ...
    confidence: str = "medium"  # high | medium | low
    vaddr: int | None = None
    decoded_preview: str | None = None  # inline preview when we decoded it confidently
    command: str | None = None  # the exact `binexplain decode '…'` to run
    needs_key: bool = False  # JWT/PGP/ciphertext — named, not decoded
    note: str = ""


@dataclass
class CrackResult:
    """Outcome of a trivial wordlist crack against a hash."""

    attempted: bool = False
    algorithm: str | None = None  # the hash algo we matched against
    plaintext: str | None = None  # recovered word, if any
    words_tried: int = 0
    note: str = ""
