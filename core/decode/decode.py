"""Auto-detect and peel common CTF encodings, chaining where the next layer is obvious.

The strategy is deliberately conservative: at each step we try the decoders whose *input
shape* matches (base64 charset, all-hex, ``%XX`` escapes, a gzip/zlib/xz/bz2 magic, …),
apply the one that yields a "better" result (more printable, or a recognised magic), and
repeat up to a small depth. Transforms that "apply" to any text — rot-N/Atbash/ROT47/A1Z26/
Morse (classical ciphers) and single/multi-byte XOR (a brute) — are NEVER silently chained:
they are reported as ranked *candidates* for a human (CLAUDE.md principle 4), and the single
best classical cipher is auto-applied only when it measurably increases readability.

Structural decoders lean entirely on the standard library (base64, binascii, codecs,
urllib.parse, html, quopri, gzip, zlib, bz2, lzma). We hand-roll only what stdlib lacks:
base58, Morse, the rot-N/ROT47/Atbash/A1Z26 brute, and multi-byte XOR.
"""

from __future__ import annotations

import base64
import binascii
import bz2
import html
import lzma
import quopri
import re
import zlib

from .models import CipherCandidate, DecodeResult, DecodeStep, KeyNeeded, XorCandidate

_MAX_DEPTH = 8
# Hard cap on the bytes any single decompression step may emit. The input to a decompressor
# is untrusted (a string pasted by the operator, or lifted verbatim from an attacker-authored
# binary), and gzip/zlib/bz2/xz all amplify wildly: a few KB can inflate to many GB (a classic
# "decompression bomb"). Bounding the output keeps a malicious blob from exhausting host memory
# — the core is shared with the web product, where input arrives over HTTP with no ARG_MAX
# backstop at all. 64 MiB is far more than any real CTF artifact and still cheap to hold.
_MAX_DECOMPRESS = 64 * 1024 * 1024
_B64_RE = re.compile(rb"^[A-Za-z0-9+/=\s]+$")
_B64URL_RE = re.compile(rb"^[A-Za-z0-9_\-=\s]+$")
_B32_RE = re.compile(rb"^[A-Z2-7=\s]+$")
_B85_RE = re.compile(rb"^[0-9A-Za-z!#$%&()*+\-;<=>?@^_`{|}~]+$")
_A85_RE = re.compile(rb"^[\x21-\x75\s]+$")
_HEX_RE = re.compile(rb"^[0-9a-fA-F\s]+$")
_URL_ESC_RE = re.compile(rb"%[0-9a-fA-F]{2}")
_QP_RE = re.compile(rb"=[0-9A-Fa-f]{2}")
_HTML_ENT_RE = re.compile(rb"&(?:#[0-9]+|#x[0-9a-fA-F]+|[a-zA-Z][a-zA-Z0-9]+);")
_MORSE_RE = re.compile(rb"^[.\-/ \t\r\n|]+$")
_A1Z26_RE = re.compile(rb"^[0-9]{1,2}(?:[ ,.\-][0-9]{1,2})+$")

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


# Common English / CTF words — a strong signal a text transform landed on real plaintext.
_WORDS = (
    "flag", "ctf", "the", "and", "this", "that", "key", "pass", "secret", "you", "are",
    "congratulations", "correct", "well", "done", "here", "your", "code", "rot", "thirteen",
    "with", "have", "from", "for", "was", "were", "password", "message", "hello", "world",
)


def _word_hits(data: bytes) -> int:
    try:
        low = data.decode("ascii").lower()
    except UnicodeDecodeError:
        return 0
    return sum(low.count(w) for w in _WORDS)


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


def _has_magic(data: bytes) -> bool:
    return any(data.startswith(sig) for sig, _ in _MAGICS)


def _looks_decodable(out: bytes) -> bool:
    """Is a decoded blob 'good' — printable text, a known file magic, or a compressed
    stream another layer can peel? Used to reject base64/hex false positives on noise."""
    return _is_printable(out) or _has_magic(out) or out[:1] == b"\x78"  # 0x78 == zlib header


# ---------------------------------------------------------------------------
# Structural decoders (stdlib). Each returns (output_bytes, codec_label) or None.
# They are shape-gated so they do not fire on arbitrary text, and the output must
# ``_looks_decodable`` so a lucky charset match on noise is rejected.
# ---------------------------------------------------------------------------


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
        return out, "base64url" if urlsafe else "base64"
    return None


def _try_base32(data: bytes) -> tuple[bytes, str] | None:
    s = re.sub(rb"\s", b"", data)
    if len(s) < 8 or len(s) % 8 != 0 or not _B32_RE.match(data):
        return None
    # base32 alphabet is a subset of upper-hex-ish; require at least one char only base32
    # carries (so we do not misread an all-hex/upper string) unless it is clearly padded.
    if not (b"=" in s or re.search(rb"[A-Z]", s)):
        return None
    try:
        out = base64.b32decode(s)
    except (binascii.Error, ValueError):
        return None
    if out and _looks_decodable(out):
        return out, "base32"
    return None


def _try_base85(data: bytes) -> tuple[bytes, str] | None:
    s = re.sub(rb"\s", b"", data)
    if len(s) < 5 or not _B85_RE.match(s):
        return None
    try:
        out = base64.b85decode(s)
    except (binascii.Error, ValueError):
        return None
    # b85 charset is broad, so demand the output read clearly better than the input.
    if out and _looks_decodable(out) and _english_score(out) > _english_score(s):
        return out, "base85"
    return None


def _try_ascii85(data: bytes) -> tuple[bytes, str] | None:
    s = data.strip()
    if len(s) < 5 or not _A85_RE.match(s):
        return None
    try:
        out = base64.a85decode(s, adobe=s.startswith(b"<~"))
    except (binascii.Error, ValueError):
        return None
    if out and _looks_decodable(out) and _english_score(out) > _english_score(s):
        return out, "ascii85"
    return None


_B58_ALPHABET = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_INDEX = {c: i for i, c in enumerate(_B58_ALPHABET)}


def base58_decode(data: bytes) -> bytes | None:
    """Bitcoin-style base58 (stdlib has no base58, so this is hand-rolled)."""
    s = data.strip()
    if not s or any(c not in _B58_INDEX for c in s):
        return None
    num = 0
    for c in s:
        num = num * 58 + _B58_INDEX[c]
    body = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    pad = len(s) - len(s.lstrip(b"1"))  # leading '1's are leading zero bytes
    return b"\x00" * pad + body


def _try_base58(data: bytes) -> tuple[bytes, str] | None:
    s = re.sub(rb"\s", b"", data)
    if len(s) < 6:
        return None
    out = base58_decode(s)
    if out and _looks_decodable(out) and _english_score(out) > _english_score(s):
        return out, "base58"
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


def _try_html(data: bytes) -> tuple[bytes, str] | None:
    if not _HTML_ENT_RE.search(data):
        return None
    try:
        text = data.decode("utf-8", "strict")
    except UnicodeDecodeError:
        return None
    out = html.unescape(text).encode("utf-8", "surrogatepass")
    if out != data and _looks_decodable(out):
        return out, "html-entities"
    return None


def _try_quopri(data: bytes) -> tuple[bytes, str] | None:
    # Need at least one real =XX escape; a lone trailing '=' is base64 padding, not QP.
    if not _QP_RE.search(data):
        return None
    out = quopri.decodestring(bytes(data))
    if out and out != data and _looks_decodable(out):
        return out, "quoted-printable"
    return None


def _zlib_bounded(data: bytes, wbits: int, cap: int = _MAX_DECOMPRESS) -> bytes | None:
    """Bounded zlib/gzip inflate. ``zlib.decompressobj`` emits at most ``max_length`` bytes and
    leaves the still-compressed remainder in ``unconsumed_tail`` (it buffers no decoded output),
    so we feed that tail back until it drains, refusing the moment output would exceed ``cap``.
    """
    d = zlib.decompressobj(wbits)
    out = bytearray()
    tail = data
    try:
        while True:
            chunk = d.decompress(tail, cap + 1 - len(out))
            out += chunk
            if len(out) > cap:
                return None  # bomb: output exceeds the cap — refuse it
            tail = d.unconsumed_tail
            if not tail:
                break
        out += d.flush()
    except zlib.error:
        return None
    return bytes(out) if len(out) <= cap else None


def _obj_bounded(decompressor, data: bytes, cap: int = _MAX_DECOMPRESS) -> bytes | None:
    """Bounded bz2/lzma inflate. ``BZ2Decompressor``/``LZMADecompressor`` buffer decoded output
    internally, so we prime with the full input then drain with empty feeds — each call capped
    by ``max_length`` — and bail the moment the total would exceed ``cap``.
    """
    out = bytearray()
    try:
        chunk = decompressor.decompress(data, cap + 1 - len(out))
        out += chunk
        while not decompressor.eof:
            if len(out) > cap:
                return None  # bomb: output exceeds the cap — refuse it
            chunk = decompressor.decompress(b"", cap + 1 - len(out))
            if not chunk and decompressor.needs_input:
                break  # truncated stream: wants more input but there is none
            out += chunk
    except (OSError, EOFError, ValueError, lzma.LZMAError):
        return None
    return bytes(out) if len(out) <= cap else None


def _try_gzip(data: bytes) -> tuple[bytes, str] | None:
    if not data.startswith(b"\x1f\x8b"):
        return None
    # 16 + MAX_WBITS selects gzip framing on the incremental decompressor.
    out = _zlib_bounded(data, 16 + zlib.MAX_WBITS)
    return (out, "gzip") if out else None


def _try_zlib(data: bytes) -> tuple[bytes, str] | None:
    if len(data) < 2 or data[0] != 0x78:  # 0x78 == zlib CMF for the common window sizes
        return None
    out = _zlib_bounded(data, zlib.MAX_WBITS)
    return (out, "zlib") if out else None


def _try_bz2(data: bytes) -> tuple[bytes, str] | None:
    if not data.startswith(b"BZh"):
        return None
    out = _obj_bounded(bz2.BZ2Decompressor(), data)
    return (out, "bzip2") if out else None


def _try_lzma(data: bytes) -> tuple[bytes, str] | None:
    # xz magic, or a raw/alone-LZMA header (0x5d 00 00, the common lzma defaults).
    if not (data.startswith(b"\xfd7zXZ\x00") or data[:3] == b"\x5d\x00\x00"):
        return None
    out = _obj_bounded(lzma.LZMADecompressor(), data)
    return (out, "xz") if out else None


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


# Order matters: decompression and structural decoders before text transforms.
_DECODERS = (
    _try_gzip, _try_zlib, _try_bz2, _try_lzma,
    _try_url, _try_html, _try_quopri,
    _try_base64, _try_base32, _try_base85, _try_ascii85, _try_base58, _try_hex,
)


# ---------------------------------------------------------------------------
# Classical ciphers — brute-forced, ranked, never silently chained (except the single
# best one when it measurably beats the input, mirroring the historical rot13 behaviour).
# ---------------------------------------------------------------------------

_MORSE_MAP = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F", "--.": "G",
    "....": "H", "..": "I", ".---": "J", "-.-": "K", ".-..": "L", "--": "M", "-.": "N",
    "---": "O", ".--.": "P", "--.-": "Q", ".-.": "R", "...": "S", "-": "T", "..-": "U",
    "...-": "V", ".--": "W", "-..-": "X", "-.--": "Y", "--..": "Z",
    "-----": "0", ".----": "1", "..---": "2", "...--": "3", "....-": "4", ".....": "5",
    "-....": "6", "--...": "7", "---..": "8", "----.": "9",
    ".-.-.-": ".", "--..--": ",", "..--..": "?", "-..-.": "/", "-....-": "-",
    "-.--.": "(", "-.--.-": ")", ".--.-.": "@", "---...": ":",
}


def _rotn(data: bytes, n: int) -> bytes:
    out = bytearray()
    for b in data:
        if 65 <= b <= 90:
            out.append((b - 65 + n) % 26 + 65)
        elif 97 <= b <= 122:
            out.append((b - 97 + n) % 26 + 97)
        else:
            out.append(b)
    return bytes(out)


def _rot47(data: bytes) -> bytes:
    out = bytearray()
    for b in data:
        out.append((b - 33 + 47) % 94 + 33 if 33 <= b <= 126 else b)
    return bytes(out)


def _atbash(data: bytes) -> bytes:
    out = bytearray()
    for b in data:
        if 65 <= b <= 90:
            out.append(90 - (b - 65))
        elif 97 <= b <= 122:
            out.append(122 - (b - 97))
        else:
            out.append(b)
    return bytes(out)


def _a1z26_decode(data: bytes) -> bytes | None:
    s = data.strip()
    if not _A1Z26_RE.match(s):
        return None
    nums = re.split(rb"[ ,.\-]+", s)
    try:
        vals = [int(n) for n in nums if n]
    except ValueError:
        return None
    if not vals or any(not 1 <= v <= 26 for v in vals):
        return None
    return bytes(96 + v for v in vals)


def morse_decode(data: bytes) -> bytes | None:
    """Decode Morse (``.-`` letters, space between letters, ``/`` or ``|`` between words)."""
    s = data.strip()
    if not s or not _MORSE_RE.match(s):
        return None
    text = s.decode("ascii")
    words = re.split(r"\s*[/|]\s*", text.strip())
    out_words = []
    for word in words:
        letters = word.split()
        decoded = "".join(_MORSE_MAP.get(code, "?") for code in letters if code)
        out_words.append(decoded)
    joined = " ".join(w for w in out_words if w)
    if not joined or ("?" in joined and joined.count("?") > len(joined) // 3):
        return None
    return joined.encode("ascii", "replace")


def cipher_candidates(data: bytes, *, top: int = 4) -> list[CipherCandidate]:
    """Brute classical ciphers over ``data``, ranked by readability (best first)."""
    scored: list[CipherCandidate] = []

    def add(cipher: str, out: bytes | None, equiv: str | None = None) -> None:
        if out:
            scored.append(
                CipherCandidate(
                    cipher=cipher, score=round(_english_score(out), 3),
                    preview=_preview(out), equivalent=equiv,
                )
            )

    for n in range(1, 26):
        equiv = _rot_tr_cmd(n) if n in (13,) else None
        add(f"rot{n}", _rotn(data, n), equiv)
    add("rot47", _rot47(data), "tr '!-~' 'P-~!-O'")
    add("atbash", _atbash(data))
    add("a1z26", _a1z26_decode(data))
    add("morse", morse_decode(data))

    scored.sort(key=lambda c: c.score, reverse=True)
    # Drop near-duplicate rot-N scores so the top list is varied, not 25 shades of garbage.
    return scored[:top]


def _rot_tr_cmd(n: int) -> str:
    lower = bytes((i - 97 + n) % 26 + 97 for i in range(97, 123)).decode()
    upper = bytes((i - 65 + n) % 26 + 65 for i in range(65, 91)).decode()
    return f"tr 'A-Za-z' '{upper}{lower}'"


# ---------------------------------------------------------------------------
# XOR — single-byte brute (fallback) and multi-byte (known or crib-guessed key).
# ---------------------------------------------------------------------------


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


def xor_multibyte(data: bytes, key: bytes) -> bytes:
    """Repeating-key XOR with a known (possibly multi-byte) key."""
    if not key:
        return data
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def xor_guess_key(data: bytes, crib: bytes = b"flag", *, max_keylen: int = 8) -> bytes | None:
    """Recover a repeating XOR key by assuming ``crib`` appears somewhere in the plaintext.

    At each candidate position the crib implies ``crib ^ ciphertext`` key bytes at key
    indices ``(pos + i) % klen``. For a key length that divides the crib evenly those bytes
    are periodic, so we can reconstruct the whole key and accept it if the blob reads clean.
    """
    for pos in range(max(1, len(data) - len(crib) + 1)):
        seg = data[pos:pos + len(crib)]
        if len(seg) < len(crib):
            break
        # key bytes implied at indices pos..pos+n
        implied = bytes(a ^ b for a, b in zip(seg, crib, strict=False))
        for klen in range(1, min(max_keylen, len(crib)) + 1):
            key: list[int | None] = [None] * klen
            consistent = True
            for i, kb in enumerate(implied):
                idx = (pos + i) % klen
                if key[idx] is not None and key[idx] != kb:
                    consistent = False
                    break
                key[idx] = kb
            if not consistent or any(k is None for k in key):
                continue  # this key length is not fully pinned by the crib here
            candidate = bytes(k for k in key if k is not None)
            out = xor_multibyte(data, candidate)
            # The crib always reproduces itself at its assumed slot, so "the crib appears"
            # proves nothing. Accept only when the whole blob is printable AND a real
            # flag-shaped token emerges — otherwise this is a coincidental printable key,
            # not the true one (single-byte English is already covered by the brute).
            if _is_printable(out) and _FLAG_RE.search(out):
                return candidate
    return None


# ---------------------------------------------------------------------------
# Keyed / crypto artifacts — named, never fake-decoded (CLAUDE.md principle 4).
# ---------------------------------------------------------------------------

_JWT_RE = re.compile(rb"^eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*$")
_PEM_RE = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----")


def detect_key_needed(data: bytes) -> KeyNeeded | None:
    """Spot a blob that needs a secret to read — JWT, a PGP/PEM block, or raw ciphertext."""
    s = data.strip()
    if _JWT_RE.match(s):
        return KeyNeeded(
            kind="JWT",
            note="JSON Web Token: the header and payload are base64url (readable), but the "
                 "third part is an HMAC/RSA signature — verifying or forging it needs the key.",
            preview=_preview(s, 80),
        )
    m = _PEM_RE.search(s)
    if m:
        label = m.group(1).decode("ascii", "replace").strip().title()
        return KeyNeeded(
            kind=f"PGP/PEM block ({label})",
            note="A PEM/PGP armored block. Decrypting or using it needs the matching private "
                 "key or passphrase — it is not an encoding you can simply peel.",
            preview=_preview(s, 80),
        )
    # High-entropy, non-printable, no known magic, not any encoding we peel: likely a raw
    # symmetric ciphertext (AES/DES/RC4). Flag it honestly rather than XOR-bruting garbage.
    # Entropy is measured against the most a blob this short *could* reach (log2(len)),
    # since a 32-byte buffer can never hit the 8-bit ceiling even when fully random.
    if len(s) >= 16 and not _is_printable(s) and not _has_magic(s) and len(s) % 8 == 0:
        from math import log2
        ceiling = log2(min(256, len(s)))
        if ceiling > 0 and _shannon_entropy(s) / ceiling >= 0.92:
            return KeyNeeded(
                kind="ciphertext (likely)",
                note="High-entropy bytes, length a multiple of 8, no file magic — this looks "
                     "like a block-cipher (AES/DES) or RC4 ciphertext. It needs the key; "
                     "there is nothing to decode without it.",
                preview=data[:24].hex(" "),
            )
    return None


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    from collections import Counter
    from math import log2
    n = len(data)
    return -sum((c / n) * log2(c / n) for c in Counter(data).values())


# ---------------------------------------------------------------------------
# Equivalent Linux one-liners — a learning aid shown beside each decode step.
# ---------------------------------------------------------------------------


def _shell_quote(data: bytes, cap: int = 200) -> str | None:
    """A single-quoted shell literal for ``data`` if it is short, clean, text; else None."""
    if len(data) > cap or not _is_printable(data) or b"'" in data or b"\n" in data:
        return None
    return "'" + data.decode("ascii", "replace") + "'"


def _equivalent(codec: str, src: bytes) -> str | None:
    """The equivalent Linux command for one decode step, where a clean one-liner exists.

    ``src`` is the *input* to this step. Text inputs get an ``echo '…' | tool`` one-liner;
    binary inputs (compression layers) get the piped tool name as the teachable bonus.
    """
    lit = _shell_quote(src)
    text_tools = {
        "base64": "base64 -d",
        "base64url": "basenc --base64url -d",
        "base32": "base32 -d",
        "hex": "xxd -r -p",
        "rot13": "tr 'A-Za-z' 'N-ZA-Mn-za-m'",
    }
    if codec in text_tools and lit is not None:
        return f"echo -n {lit} | {text_tools[codec]}"
    pipe_tools = {
        "gzip": "gzip -d", "bzip2": "bzip2 -d", "xz": "xz -d",
        "zlib": "zlib-flate -uncompress",
    }
    if codec in pipe_tools:
        return f"… | {pipe_tools[codec]}"
    return None


def _reason(codec: str) -> str:
    return {
        "base64": "characters are all in the base64 alphabet and the length is a multiple of 4",
        "base64url": "URL-safe base64 alphabet (- and _) with a valid length",
        "base32": "characters are all in the base32 alphabet (A-Z, 2-7) with a valid length",
        "base85": "decodes cleanly from the base85 alphabet into readable bytes",
        "ascii85": "decodes cleanly from the Ascii85 alphabet into readable bytes",
        "base58": "decodes cleanly from the base58 (Bitcoin) alphabet into readable bytes",
        "hex": "all hex digits, even length — decodes to clean bytes",
        "url": "contains %XX percent-escapes",
        "html-entities": "contains &…; HTML entities",
        "quoted-printable": "contains =XX quoted-printable escapes",
        "gzip": "starts with the gzip magic 1f 8b",
        "zlib": "starts with a zlib header (0x78 …)",
        "bzip2": "starts with the bzip2 magic 'BZh'",
        "xz": "starts with the xz/lzma magic",
        "rot13": "rotating 13 makes the text read as English",
    }.get(codec, codec)


# ---------------------------------------------------------------------------
# The peeler.
# ---------------------------------------------------------------------------


def auto_decode(
    data: str | bytes, *, max_depth: int = _MAX_DEPTH, xor_key: str | bytes | None = None
) -> DecodeResult:
    """Peel obvious encoding layers off ``data``; never raises.

    ``xor_key`` (optional) applies a known repeating-key XOR first, as a declared step.
    """
    raw = data.encode("utf-8", "surrogateescape") if isinstance(data, str) else bytes(data)
    original = data if isinstance(data, str) else _preview(raw, 200)
    result = DecodeResult(original=original)

    current = raw.strip()

    if xor_key:
        kb = xor_key.encode() if isinstance(xor_key, str) else bytes(xor_key)
        if kb:
            out = xor_multibyte(current, kb)
            result.steps.append(
                DecodeStep(
                    codec=f"xor(key={kb!r})",
                    reason=f"applied the supplied {len(kb)}-byte repeating XOR key",
                    preview=_preview(out),
                )
            )
            current = out

    # A keyed artifact as the whole input: name it, do not fake-decode it.
    keyed = detect_key_needed(current)
    if keyed is not None:
        result.key_needed = keyed
        result.final_hex = current.hex()
        if _is_printable(current):
            result.printable = True
            result.final_text = current.decode("utf-8", "replace")
        result.suggestions.append(
            f"This looks like a {keyed.kind} — {keyed.note}"
        )
        return result

    for _ in range(max_depth):
        applied = False
        for decoder in _DECODERS:
            got = decoder(current)
            if got is None:
                continue
            out, codec = got
            result.steps.append(
                DecodeStep(
                    codec=codec, reason=_reason(codec), preview=_preview(out),
                    equivalent=_equivalent(codec, current),
                )
            )
            current = out
            applied = True
            break
        if applied:
            continue
        # No structural layer fit — try the single best classical cipher, and chain it only
        # if it measurably increases readability (never silently, per principle 4).
        best = _best_cipher_step(current)
        if best is not None:
            out, codec = best
            result.steps.append(
                DecodeStep(
                    codec=codec, reason=_reason(codec) if codec == "rot13"
                    else f"{codec} makes the text read as English/CTF words",
                    preview=_preview(out), equivalent=_equivalent(codec, current),
                )
            )
            current = out
            continue
        break

    result.final_hex = current.hex()
    if _is_printable(current):
        result.printable = True
        result.final_text = current.decode("utf-8", "replace")

    if not result.steps:
        # Nothing peeled — offer ranked classical-cipher and XOR guesses (common last
        # resorts), ranked by readability so we never dump a wall of garbage.
        result.cipher_candidates = cipher_candidates(current)
        result.xor_candidates = xor_bruteforce(current)
        guessed = xor_guess_key(current)
        if guessed is not None:
            result.suggestions.append(
                f"A repeating-XOR key {guessed!r} (guessed from the crib 'flag') makes it "
                f"readable — re-run with `--xor-key '{guessed.decode('latin-1')}'`."
            )
        result.suggestions.append(
            "No standard encoding matched. The top classical-cipher and single-byte-XOR "
            "guesses are shown — pick the one that reads like text, or try `identify`."
        )
    elif not result.printable:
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


def _best_cipher_step(current: bytes) -> tuple[bytes, str] | None:
    """Return the single best classical-cipher transform IF it beats the input's
    readability (so we only auto-chain a cipher that actually reveals plaintext)."""
    base = _english_score(current)
    base_words = _word_hits(current)
    cands = cipher_candidates(current, top=1)
    if not cands:
        return None
    top = cands[0]
    # Re-derive the output for the winning cipher (candidates carry only a preview).
    out = _apply_cipher(current, top.cipher)
    if out is None:
        return None
    if _word_hits(out) > base_words and _english_score(out) > base:
        return out, top.cipher
    return None


def _apply_cipher(data: bytes, cipher: str) -> bytes | None:
    if cipher.startswith("rot") and cipher[3:].isdigit():
        return _rotn(data, int(cipher[3:]))
    return {
        "rot47": lambda: _rot47(data),
        "atbash": lambda: _atbash(data),
        "a1z26": lambda: _a1z26_decode(data),
        "morse": lambda: morse_decode(data),
    }.get(cipher, lambda: None)()
