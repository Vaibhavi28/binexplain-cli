"""Encoded-content detection for recon/explain: find strings inside a binary that look
encoded, encrypted, or keyed, and surface each in plain language with a decode command.

This is the bridge between the recon engine (which gives us the binary's strings and their
addresses) and the decode engine (which can peel an encoding). Every finding is evidence-
specific (CLAUDE.md principle 2): the probable encoding, the exact string, its address, and
the precise ``binexplain decode '…'`` to run — with an inline decoded preview when we are
confident. Keyed artifacts (JWT, PGP, raw ciphertext) are NAMED, never fake-decoded
(principle 4). Deterministic and instant — pure pattern matching, hot-path friendly.
"""

from __future__ import annotations

import re

from .decode import (
    _MAGICS,
    _is_printable,
    _preview,
    _shannon_entropy,
    _try_base32,
    _try_base64,
    _try_hex,
    detect_key_needed,
    morse_decode,
)
from .models import EncodedFinding

# A base64 blob only becomes a *medium*-confidence lead at this length; below it we surface
# a base64/base32/hex finding ONLY when it actually decodes to readable text, so ordinary
# long identifiers ("initialization", "Segmentation") are not mislabelled as encoded.
_UNDECODED_MIN = 24

_B64_BLOB = re.compile(r"^[A-Za-z0-9+/]{12,}={0,2}$")
_B64URL_BLOB = re.compile(r"^[A-Za-z0-9_\-]{12,}={0,2}$")
_B32_BLOB = re.compile(r"^[A-Z2-7]{16,}={0,8}$")
_HEX_BLOB = re.compile(r"^[0-9a-fA-F]{16,}$")
_MORSE_BLOB = re.compile(r"^[.\-/ |]{6,}$")


def _shorten(value: str, cap: int = 48) -> str:
    return value if len(value) <= cap else value[:cap] + "…"


def _command(value: str) -> str:
    """The exact decode command for a string, single-quote-escaped for the shell."""
    safe = value.replace("'", "'\\''")
    return f"binexplain decode '{safe}'"


def _targeted_decode(stripped: str) -> tuple[str, bytes] | None:
    """Decode ``stripped`` with the single stdlib decoder its shape implies — never the full
    auto-decode pipeline, so a plain identifier is not "decoded" by a wandering cipher pass.

    Returns ``(codec_label, output_bytes)`` or None. The underlying ``_try_*`` helpers already
    enforce the exact charset, a valid length, and that the output ``_looks_decodable``.
    """
    sb = stripped.encode("utf-8", "surrogateescape")
    is_b64url = _B64URL_BLOB.match(stripped) and ("_" in stripped or "-" in stripped)
    if _B64_BLOB.match(stripped) or is_b64url:
        got = _try_base64(sb)
        if got is not None:
            return got[1], got[0]
    if _B32_BLOB.match(stripped):
        got = _try_base32(sb)
        if got is not None:
            return got[1], got[0]
    if _HEX_BLOB.match(stripped) and len(stripped) % 2 == 0:
        got = _try_hex(sb)
        if got is not None:
            return got[1], got[0]
    if _MORSE_BLOB.match(stripped) and (" " in stripped or "/" in stripped):
        out = morse_decode(sb)
        if out is not None:
            return "morse", out
    return None


def _scan_one(value: str, vaddr: int | None) -> EncodedFinding | None:
    raw = value.encode("utf-8", "surrogateescape")
    stripped = value.strip()

    # 1) Keyed artifacts first — name them, never fake-decode (principle 4).
    keyed = detect_key_needed(raw)
    if keyed is not None:
        return EncodedFinding(
            value=_shorten(value), encoding=keyed.kind, confidence="high", vaddr=vaddr,
            needs_key=True, note=keyed.note,
        )

    # 2) A structural encoding whose exact decoder actually fires on this string.
    decoded = _targeted_decode(stripped)
    if decoded is not None:
        encoding, out = decoded
        if _is_printable(out):
            return EncodedFinding(
                value=_shorten(value), encoding=encoding, confidence="high", vaddr=vaddr,
                decoded_preview=_shorten(_preview(out, 80), 80),
                command=_command(stripped),
                note=f"string is {encoding}-encoded and decodes to readable text",
            )
        magic = next((name for sig, name in _MAGICS if out.startswith(sig)), None)
        note = (f"string is {encoding}-encoded and decodes to a {magic}"
                if magic else
                f"string is {encoding}-encoded and decodes to binary data (may be a nested "
                "encoding or a raw file)")
        return EncodedFinding(
            value=_shorten(value), encoding=encoding, confidence="medium", vaddr=vaddr,
            command=_command(stripped), note=note,
        )

    # 3) High-entropy printable blob with no clean shape — possible packed/encoded/encrypted.
    if (
        len(raw) >= _UNDECODED_MIN
        and _is_printable(raw)
        and " " not in stripped
        and _shannon_entropy(raw) >= 4.6
    ):
        return EncodedFinding(
            value=_shorten(value), encoding="high-entropy", confidence="low", vaddr=vaddr,
            command=_command(stripped),
            note="long, high-entropy string with no obvious encoding — could be encoded, "
                 "packed, or encrypted; try decoding it or checking its entropy.",
        )
    return None


def scan_encoded(entries: list, *, max_findings: int = 25) -> list[EncodedFinding]:
    """Scan raw string entries (rizin dicts, or (value, vaddr) pairs, or plain strings) for
    encoded/keyed content. Never raises; returns ranked findings (high confidence first)."""
    findings: list[EncodedFinding] = []
    seen: set[str] = set()
    for entry in entries or []:
        value, vaddr = _coerce(entry)
        if not value or value in seen:
            continue
        seen.add(value)
        try:
            found = _scan_one(value, vaddr)
        except Exception:
            found = None
        if found is not None:
            findings.append(found)

    # Rank by confidence (high first); within a tier, a decodable finding outranks a keyed
    # artifact we can only name (needs_key sorts last: False=0 before True=1).
    order = {"high": 0, "medium": 1, "low": 2}
    findings.sort(key=lambda f: (order.get(f.confidence, 3), f.needs_key))
    return findings[:max_findings]


def _coerce(entry) -> tuple[str | None, int | None]:
    if isinstance(entry, dict):
        value = entry.get("string")
        vaddr = entry.get("vaddr")
        return (value if isinstance(value, str) else None,
                vaddr if isinstance(vaddr, int) and not isinstance(vaddr, bool) else None)
    if isinstance(entry, (tuple, list)) and entry:
        value = entry[0]
        vaddr = entry[1] if len(entry) > 1 else None
        return (value if isinstance(value, str) else None,
                vaddr if isinstance(vaddr, int) else None)
    if isinstance(entry, str):
        return entry, None
    return None, None
