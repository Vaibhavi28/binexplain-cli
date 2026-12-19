"""Phase 4 — decode / identify / crack helpers (Feature 3).

Pure, deterministic, no external tools, so these always run.
"""

from __future__ import annotations

import base64
import binascii
import dataclasses
import gzip
import hashlib
import zlib

from core.decode import auto_decode, crack_hash, identify, xor_bruteforce

# --- decode --------------------------------------------------------------------


def test_decode_base64():
    r = auto_decode(base64.b64encode(b"flag{b64}").decode())
    assert r.final_text == "flag{b64}"
    assert [s.codec for s in r.steps] == ["base64"]


def test_decode_hex():
    r = auto_decode(binascii.hexlify(b"flag{hex}").decode())
    assert r.final_text == "flag{hex}"
    assert r.steps[0].codec == "hex"


def test_decode_url():
    r = auto_decode("flag%7Burl_%2B_escapes%7D")
    assert r.final_text == "flag{url_+_escapes}"
    assert r.steps[0].codec == "url"


def test_decode_rot13_only_when_it_reveals_words():
    r = auto_decode("synt{ebg_guvegrra}")
    assert r.final_text == "flag{rot_thirteen}"
    assert r.steps[0].codec == "rot13"


def test_plain_text_is_left_alone():
    r = auto_decode("the quick brown fox jumps")
    assert r.steps == []
    assert r.final_text == "the quick brown fox jumps"


def test_decode_chains_base64_then_gzip():
    blob = base64.b64encode(gzip.compress(b"flag{chained}")).decode()
    r = auto_decode(blob)
    assert [s.codec for s in r.steps] == ["base64", "gzip"]
    assert r.final_text == "flag{chained}"


def test_decode_chains_base64_then_zlib():
    blob = base64.b64encode(zlib.compress(b"flag{zlibbed}")).decode()
    r = auto_decode(blob)
    assert r.steps[-1].codec == "zlib"
    assert r.final_text == "flag{zlibbed}"


def test_decompression_bomb_is_refused_not_inflated():
    """A tiny compressed blob that inflates past the cap must be refused, never expanded
    into memory (decompression-bomb DoS guard). The small compressed bytes should pass
    through auto_decode without a gzip/zlib/bz2/xz step being taken on them."""
    import bz2 as _bz2
    import lzma as _lzma

    from core.decode.decode import _MAX_DECOMPRESS, _try_bz2, _try_gzip, _try_lzma, _try_zlib

    payload = b"\x00" * (_MAX_DECOMPRESS + 4096)  # just over the cap once inflated
    assert _try_gzip(gzip.compress(payload)) is None
    assert _try_zlib(zlib.compress(payload)) is None
    assert _try_bz2(_bz2.compress(payload)) is None
    assert _try_lzma(_lzma.compress(payload)) is None

    # And the public pipeline does not take a decompression step on the bomb either.
    bomb_b64 = base64.b64encode(gzip.compress(payload)).decode()
    r = auto_decode(bomb_b64)
    assert "gzip" not in [s.codec for s in r.steps]


def test_decompression_under_cap_still_decodes():
    body = b"B" * (1024 * 1024)  # 1 MiB, well under the cap
    assert _try_gzip_ok(body)


def _try_gzip_ok(body: bytes) -> bool:
    from core.decode.decode import _try_gzip

    out = _try_gzip(gzip.compress(body))
    return out is not None and out[0] == body


def test_decode_xor_fallback_finds_the_key():
    cipher = bytes(b ^ 0x42 for b in b"flag{xored_blob}")
    r = auto_decode(cipher)
    assert not r.steps  # no standard layer matched
    assert r.xor_candidates
    top = r.xor_candidates[0]
    assert top.key == 0x42 and "flag{xored_blob}" in top.preview


def test_xor_bruteforce_ranks_the_right_key_first():
    cipher = bytes(b ^ 0x13 for b in b"the secret flag is here")
    assert xor_bruteforce(cipher)[0].key == 0x13


def test_decode_result_is_json_clean():
    data = dataclasses.asdict(auto_decode(base64.b64encode(b"hi").decode()))
    assert "final_hex" in data and "steps" in data


# --- identify ------------------------------------------------------------------


def _names(text):
    return [g.name for g in identify(text).hash_guesses]


def test_identify_hash_lengths():
    assert "MD5" in _names(hashlib.md5(b"x").hexdigest())
    assert "SHA-1" in _names(hashlib.sha1(b"x").hexdigest())
    assert "SHA-256" in _names(hashlib.sha256(b"x").hexdigest())
    assert "SHA-512" in _names(hashlib.sha512(b"x").hexdigest())


def test_identify_md5_is_ambiguous_with_ntlm():
    names = _names(hashlib.md5(b"x").hexdigest())
    assert {"MD5", "NTLM"} <= set(names)  # honest about the ambiguity


def test_identify_prefixed_hashes():
    assert _names("$2b$12$" + "a" * 53) == ["bcrypt"]
    assert _names("$6$salt$" + "b" * 86) == ["sha512crypt"]


def test_identify_file_type_by_magic():
    assert identify(b"\x7fELF\x02\x01\x01\x00").file_type == "ELF executable"
    assert identify(b"\x89PNG\r\n\x1a\n...").file_type == "PNG image"
    assert identify(b"%PDF-1.7").file_type == "PDF document"


def test_identify_encodings_present():
    r = identify(base64.b64encode(b"some data here padded").decode())
    assert "base64" in r.encodings_present


def test_identify_plain_text_notes():
    r = identify("just a normal sentence, nothing special")
    assert not r.hash_guesses and not r.file_type
    assert r.notes


# --- crack ---------------------------------------------------------------------


def test_crack_builtin_wordlist_hits():
    res = crack_hash(hashlib.md5(b"password").hexdigest())
    assert res.attempted and res.plaintext == "password" and res.algorithm == "md5"


def test_crack_sha256_builtin():
    res = crack_hash(hashlib.sha256(b"letmein").hexdigest())
    assert res.plaintext == "letmein"


def test_crack_supplied_wordlist():
    secret = "zzsecretzz"
    res = crack_hash(hashlib.sha1(secret.encode()).hexdigest(), wordlist=["nope", secret])
    assert res.plaintext == secret and res.words_tried == 2


def test_crack_skips_salted_hash_gracefully():
    res = crack_hash("$6$salt$abcdef")
    assert not res.attempted and "john or hashcat" in res.note


def test_crack_skips_unknown_length():
    res = crack_hash("abcdef")  # 6 hex -> no standard algo
    assert not res.attempted and res.plaintext is None


def test_crack_no_match_reports_count():
    res = crack_hash(hashlib.md5(b"not-in-any-list-xyz").hexdigest())
    assert res.attempted and res.plaintext is None and res.words_tried > 0
