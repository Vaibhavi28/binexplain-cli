"""Identify a blob: likely hash type (by length/format), file type (by magic), encodings.

All deterministic pattern matching — a hash length is a *fact*, but which algorithm produced
it is a *hypothesis* (a 32-hex string is MD5 or NTLM or MD4 or a CRC pair…), so every hash
guess carries a confidence and the ambiguity is stated, never hidden (CLAUDE.md principle 3).
"""

from __future__ import annotations

import hashlib
import re

from .decode import _MAGICS, _is_printable
from .models import CrackResult, HashGuess, IdentifyResult

_HEX_ONLY = re.compile(r"^[0-9a-fA-F]+$")
_B64_CHARS = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
_URL_ESC = re.compile(r"%[0-9a-fA-F]{2}")

# Hex-hash length (in characters) -> candidate algorithms. Ambiguity is the point.
_HEX_HASH_BY_LEN: dict[int, list[tuple[str, int, str]]] = {
    8: [("CRC-32", 32, "low"), ("Adler-32", 32, "low")],
    16: [("CRC-64", 64, "low")],
    32: [("MD5", 128, "medium"), ("NTLM", 128, "medium"), ("MD4", 128, "low")],
    40: [("SHA-1", 160, "high"), ("RIPEMD-160", 160, "low")],
    56: [("SHA-224", 224, "high"), ("SHA3-224", 224, "low")],
    64: [("SHA-256", 256, "high"), ("SHA3-256", 256, "low"), ("BLAKE2s", 256, "low")],
    96: [("SHA-384", 384, "high"), ("SHA3-384", 384, "low")],
    128: [("SHA-512", 512, "high"), ("SHA3-512", 512, "low"), ("BLAKE2b", 512, "low")],
}

# Prefixed (crypt-style) hashes — these are unambiguous.
_PREFIX_HASHES = (
    ("$2a$", "bcrypt"), ("$2b$", "bcrypt"), ("$2y$", "bcrypt"),
    ("$1$", "md5crypt"), ("$5$", "sha256crypt"), ("$6$", "sha512crypt"),
    ("$argon2", "argon2"), ("$y$", "yescrypt"), ("{SHA}", "LDAP SHA-1"),
)


def _detect_encodings(text: str, raw: bytes) -> list[str]:
    present: list[str] = []
    stripped = re.sub(r"\s", "", text)
    if _URL_ESC.search(text):
        present.append("url-encoded")
    if len(stripped) >= 2 and len(stripped) % 2 == 0 and _HEX_ONLY.match(stripped):
        present.append("hex")
    if len(stripped) >= 4 and len(stripped) % 4 == 0 and _B64_CHARS.match(stripped):
        present.append("base64")
    if raw.startswith(b"\x1f\x8b"):
        present.append("gzip")
    elif raw[:1] == b"\x78":
        present.append("zlib (likely)")
    return present


def _hash_guesses(text: str) -> list[HashGuess]:
    guesses: list[HashGuess] = []
    for prefix, name in _PREFIX_HASHES:
        if text.startswith(prefix):
            guesses.append(HashGuess(name=name, confidence="high", note=f"'{prefix}' prefix"))
            return guesses  # a crypt prefix is definitive
    s = text.strip()
    if _HEX_ONLY.match(s):
        for name, bits, conf in _HEX_HASH_BY_LEN.get(len(s), []):
            guesses.append(
                HashGuess(name=name, bits=bits, confidence=conf, note=f"{len(s)} hex chars")
            )
    return guesses


def _file_type(raw: bytes) -> tuple[str | None, str | None]:
    for sig, name in _MAGICS:
        if raw.startswith(sig):
            return name, f"magic bytes {sig[:4].hex(' ')}"
    return None, None


def identify(
    data: str | bytes, *, source: str = "<string>", is_file: bool = False
) -> IdentifyResult:
    """Classify ``data``: hash guesses, file type, encodings present. Never raises."""
    raw = data.encode("utf-8", "surrogateescape") if isinstance(data, str) else bytes(data)
    text = data if isinstance(data, str) else raw.decode("utf-8", "replace")
    res = IdentifyResult(source=source, length=len(raw), is_file=is_file)
    res.printable = _is_printable(raw)

    res.file_type, res.magic_detail = _file_type(raw)
    if res.printable:
        res.encodings_present = _detect_encodings(text, raw)
        res.hash_guesses = _hash_guesses(text)

    if not res.hash_guesses and not res.file_type and not res.encodings_present:
        if res.printable:
            res.notes.append("Looks like plain text — no hash, encoding, or known file type.")
        else:
            res.notes.append("Binary data with no recognised magic — could be raw/encrypted.")
    return res


# A tiny built-in wordlist so the opt-in crack works with zero setup. Deliberately small —
# this is the "trivial hash" convenience, not a cracking rig.
_BUILTIN_WORDS = (
    "password", "123456", "admin", "root", "letmein", "secret", "flag", "ctf",
    "hunter2", "qwerty", "welcome", "test", "guest", "toor", "changeme", "god",
    "password123", "iloveyou", "monkey", "dragon", "abc123", "pass", "login",
)

_HEXLEN_TO_ALGO = {32: "md5", 40: "sha1", 56: "sha224", 64: "sha256", 96: "sha384", 128: "sha512"}


def crack_hash(digest: str, *, wordlist: list[str] | None = None) -> CrackResult:
    """Try a small wordlist against a plain hex hash (md5/sha-family). Opt-in, graceful.

    Only the unsalted hex hashes map cleanly to a hashlib algorithm by length; a salted
    crypt hash ($6$…) is skipped with a note (that needs a real cracker like john/hashcat).
    """
    s = digest.strip()
    res = CrackResult()
    if not _HEX_ONLY.match(s):
        res.note = "not a plain hex hash — salted/crypt hashes need john or hashcat (skipped)"
        return res
    algo = _HEXLEN_TO_ALGO.get(len(s))
    if algo is None:
        res.note = f"length {len(s)} does not map to a known unsalted hex hash (skipped)"
        return res
    if algo not in hashlib.algorithms_available:
        res.note = f"{algo} unavailable in this Python build (skipped)"
        return res

    words = list(wordlist) if wordlist else list(_BUILTIN_WORDS)
    res.attempted = True
    res.algorithm = algo
    target = s.lower()
    for word in words:
        res.words_tried += 1
        if hashlib.new(algo, word.encode()).hexdigest() == target:
            res.plaintext = word
            res.note = f"recovered from the {'supplied' if wordlist else 'built-in'} wordlist"
            return res
    res.note = f"no match in {res.words_tried} words (try a bigger wordlist with --wordlist)"
    return res
