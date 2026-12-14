"""Auto-detect and peel common CTF encodings, chaining where the next layer is obvious.

The strategy is deliberately conservative: at each step we try the decoders whose *input
shape* matches (base64 charset, all-hex, ``%XX`` escapes, a gzip/zlib magic), apply the one
that yields a "better" result (more printable, or a recognised magic), and repeat up to a
small depth. rot13 is only chained when it measurably increases English-likeness, because
it is a bijection that "applies" to any text. Single-byte XOR is a brute force, so it is
reported as ranked *candidates* for a human, never silently chained (CLAUDE.md principle 4).
"""

from __future__ import annotations

import base64
import binascii
import codecs
import gzip
import re
import zlib

from .models import DecodeResult, DecodeStep, XorCandidate

_MAX_DEPTH = 6
_B64_RE = re.compile(rb"^[A-Za-z0-9+/=\s]+$")
_B64URL_RE = re.compile(rb"^[A-Za-z0-9_\-=\s]+$")
_HEX_RE = re.compile(rb"^[0-9a-fA-F\s]+$")
_URL_ESC_RE = re.compile(rb"%[0-9a-fA-F]{2}")

# Common English letters + space, for a cheap "is this English text" score.
_COMMON = b"etaoinshrdlucmfwypvbgkjqxz ETAOINSHRDLU"
# A flag-shaped string is the strongest signal in CTF data that we decoded correctly.
_FLAG_RE = re.compile(rb"[A-Za-z0-9_]{2,24}\{[\x20-\x7e]{3,200}\}")


def _printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    ok = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    return ok / len(data)


def _is_printable(data: bytes) -> bool:
    return _printable_ratio(data) >= 0.95


def _english_score(data: bytes) -> float:
    """Rough score: printable ratio plus a bonus for common-letter frequency."""
    if not data:
        return 0.0
    pr = _printable_ratio(data)
    common = sum(1 for b in data if b in _COMMON) / len(data)
    flaggy = 2.0 if _FLAG_RE.search(data) else 0.0  # decoded CTF data usually reveals a flag
    words = 0.4 * min(_word_hits(data), 5)  # real English/CTF words are a strong signal
    return pr + common + flaggy + words


def _preview(data: bytes, cap: int = 120) -> str:
    text = data[:cap].decode("utf-8", "replace")
    return text + ("…" if len(data) > cap else "")


def _looks_decodable(out: bytes) -> bool:
    """Is a decoded blob 'good' — printable text, a known file magic, or a compressed
    stream another layer can peel? Used to reject base64/hex false positives on noise."""
    return _is_printable(out) or _has_magic(out) or out[:1] == b"\x78"  # 0x78 == zlib header


def _try_base64(data: bytes) -> tuple[bytes, str] | None:
    s = re.sub(rb"\s", b"", data)
    if len(s) < 4 or len(s) % 4 != 0:
        return None
    standard = bool(_B64_RE.match(data))
    urlsafe = bool(_B64URL_RE.match(data)) and (b"_" in s or b"-" in s)
    if not (standard or urlsafe):
        return None
    try:
        out = base64.urlsafe_b64decode(s) if urlsafe else base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return None
    if not out:
        return None
    # Guard against a false positive: plain text is itself valid base64 charset. Accept only
    # if the output is clearly printable text or carries a known binary magic.
    if _looks_decodable(out):
        label = "base64url" if urlsafe else "base64"
        return out, label
    return None


def _try_hex(data: bytes) -> tuple[bytes, str] | None:
    s = re.sub(rb"\s", b"", data)
    if len(s) < 2 or len(s) % 2 != 0 or not _HEX_RE.match(data):
        return None
    try:
        out = binascii.unhexlify(s)
    except (binascii.Error, ValueError):
        return None
    if _looks_decodable(out):
        return out, "hex"
    return None


def _try_url(data: bytes) -> tuple[bytes, str] | None:
    if not _URL_ESC_RE.search(data):
        return None
    from urllib.parse import unquote_to_bytes

    out = unquote_to_bytes(bytes(data))
    if out != data:
        return out, "url"
    return None


def _try_gzip(data: bytes) -> tuple[bytes, str] | None:
    if not data.startswith(b"\x1f\x8b"):
        return None
    try:
        return gzip.decompress(data), "gzip"
    except (OSError, EOFError, zlib.error):
        return None


def _try_zlib(data: bytes) -> tuple[bytes, str] | None:
    if len(data) < 2 or data[0] != 0x78:  # 0x78 == zlib CMF for the common window sizes
        return None
    try:
        return zlib.decompress(data), "zlib"
    except zlib.error:
        return None


# Common English / CTF words — a rot13 pass is only chained when it reveals more of these
# than the input had (rot13 is a bijection, so a generic "more printable" test never fires).
_WORDS = (
    "flag", "ctf", "the", "and", "this", "that", "key", "pass", "secret", "you", "are",
    "congratulations", "correct", "well", "done", "here", "your", "code", "rot", "thirteen",
)


def _word_hits(data: bytes) -> int:
    try:
        low = data.decode("ascii").lower()
    except UnicodeDecodeError:
        return 0
    return sum(low.count(w) for w in _WORDS)


def _try_rot13(data: bytes) -> tuple[bytes, str] | None:
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        return None
    rotated = codecs.encode(text, "rot13").encode("ascii", "replace")
    # Only chain rot13 if it exposes real English/CTF words the input did not have.
    if _word_hits(rotated) > _word_hits(data):
        return rotated, "rot13"
    return None


_MAGICS = (
    (b"\x7fELF", "ELF executable"),
    (b"PK\x03\x04", "ZIP archive"),
    (b"\x1f\x8b", "gzip stream"),
    (b"\x89PNG\r\n\x1a\n", "PNG image"),
    (b"\xff\xd8\xff", "JPEG image"),
    (b"%PDF", "PDF document"),
    (b"BZh", "bzip2 archive"),
    (b"BM", "BMP image"),
    (b"GIF8", "GIF image"),
    (b"\xfd7zXZ\x00", "xz archive"),
    (b"Rar!", "RAR archive"),
)


def _has_magic(data: bytes) -> bool:
    return any(data.startswith(sig) for sig, _ in _MAGICS)


# Order matters: decompression and structural decoders before text transforms.
_DECODERS = (_try_gzip, _try_zlib, _try_url, _try_base64, _try_hex, _try_rot13)


def xor_bruteforce(data: bytes, *, top: int = 3) -> list[XorCandidate]:
    """Single-byte XOR over all 256 keys, ranked by English-likeness (best first)."""
    scored: list[XorCandidate] = []
    for key in range(256):
        out = bytes(b ^ key for b in data)
        scored.append(
            XorCandidate(key=key, score=round(_english_score(out), 3), preview=_preview(out))
        )
    scored.sort(key=lambda c: c.score, reverse=True)
    return scored[:top]


def auto_decode(data: str | bytes, *, max_depth: int = _MAX_DEPTH) -> DecodeResult:
    """Peel obvious encoding layers off ``data``; never raises."""
    raw = data.encode("utf-8", "surrogateescape") if isinstance(data, str) else bytes(data)
    original = data if isinstance(data, str) else _preview(raw, 200)
    result = DecodeResult(original=original)

    current = raw.strip()
    for _ in range(max_depth):
        applied = False
        for decoder in _DECODERS:
            got = decoder(current)
            if got is None:
                continue
            out, codec = got
            result.steps.append(
                DecodeStep(codec=codec, reason=_reason(codec, current), preview=_preview(out))
            )
            current = out
            applied = True
            break
        if not applied:
            break

    result.final_hex = current.hex()
    if _is_printable(current):
        result.printable = True
        result.final_text = current.decode("utf-8", "replace")

    if not result.steps:
        # Nothing peeled — offer a XOR brute (a very common last resort) and note it.
        result.xor_candidates = xor_bruteforce(current)
        result.suggestions.append(
            "No standard encoding matched. The top single-byte-XOR guesses are shown — "
            "try the one that reads like text, or check `identify` for a hash/file type."
        )
    else:
        if not result.printable:
            magic = next((name for sig, name in _MAGICS if current.startswith(sig)), None)
            if magic:
                result.suggestions.append(
                    f"The result is binary data — it looks like a {magic}. Save it to a file "
                    "and run `identify` / `explain` on it."
                )
            else:
                result.suggestions.append(
                    "The result is binary (not text). It may need another layer, or it is "
                    "a raw file — try saving it and running `identify`."
                )
    return result


def _reason(codec: str, data: bytes) -> str:
    return {
        "base64": "characters are all in the base64 alphabet and the length is a multiple of 4",
        "base64url": "URL-safe base64 alphabet (- and _) with a valid length",
        "hex": "all hex digits, even length — decodes to clean bytes",
        "url": "contains %XX percent-escapes",
        "gzip": "starts with the gzip magic 1f 8b",
        "zlib": "starts with a zlib header (0x78 …)",
        "rot13": "rotating 13 makes the text read as English",
    }.get(codec, codec)
