"""Smart-decode expansion (branch feat/smart-decode): extra stdlib + hand-rolled codecs,
equivalent Linux commands, classical-cipher ranking, multi-byte XOR, keyed-artifact flagging.

Pure, deterministic, no external tools — always runs.
"""

from __future__ import annotations

import base64
import bz2
import dataclasses
import lzma

from core.decode import (
    auto_decode,
    base58_decode,
    cipher_candidates,
    detect_key_needed,
    morse_decode,
    xor_guess_key,
    xor_multibyte,
)
from core.decode.decode import _atbash, _rotn

# --- new stdlib structural decoders ------------------------------------------


def test_decode_base32():
    r = auto_decode(base64.b32encode(b"flag{base32}").decode())
    assert r.final_text == "flag{base32}"
    assert r.steps[0].codec == "base32"


def test_decode_base85():
    r = auto_decode(base64.b85encode(b"flag{base85_payload}").decode())
    assert r.final_text == "flag{base85_payload}"
    assert r.steps[0].codec == "base85"


def test_decode_ascii85():
    r = auto_decode(base64.a85encode(b"flag{ascii85_payload}").decode())
    assert r.final_text == "flag{ascii85_payload}"
    assert r.steps[0].codec == "ascii85"


def test_decode_html_entities():
    r = auto_decode("flag&#123;html_&amp;_entities&#125;")
    assert r.final_text == "flag{html_&_entities}"
    assert r.steps[0].codec == "html-entities"


def test_decode_quoted_printable():
    r = auto_decode("flag=7Bquoted=5Fprintable=7D")
    assert r.final_text == "flag{quoted_printable}"
    assert r.steps[0].codec == "quoted-printable"


def test_decode_chains_base64_then_bzip2():
    blob = base64.b64encode(bz2.compress(b"flag{bzip2_chained}")).decode()
    r = auto_decode(blob)
    assert [s.codec for s in r.steps] == ["base64", "bzip2"]
    assert r.final_text == "flag{bzip2_chained}"


def test_decode_chains_base64_then_xz():
    blob = base64.b64encode(lzma.compress(b"flag{xz_chained}")).decode()
    r = auto_decode(blob)
    assert r.steps[-1].codec == "xz"
    assert r.final_text == "flag{xz_chained}"


def test_decode_base64url_variant():
    # This plaintext's base64 uses + and /, so the URL-safe form carries - and _ instead.
    payload = b"flag{>>>???}"
    enc = base64.urlsafe_b64encode(payload).decode()
    assert "-" in enc and "_" in enc
    r = auto_decode(enc)
    assert r.steps and r.steps[0].codec == "base64url"
    assert r.final_text == "flag{>>>???}"


# --- hand-rolled: base58 ------------------------------------------------------


def _b58encode(b: bytes) -> str:
    from core.decode.decode import _B58_ALPHABET

    num = int.from_bytes(b, "big")
    out = bytearray()
    while num:
        num, rem = divmod(num, 58)
        out.append(_B58_ALPHABET[rem])
    pad = len(b) - len(b.lstrip(b"\x00"))
    return (b"1" * pad + bytes(reversed(out))).decode()


def test_base58_roundtrip():
    assert base58_decode(_b58encode(b"flag{b58}").encode()) == b"flag{b58}"


def test_decode_base58():
    r = auto_decode(_b58encode(b"flag{base58_wins}"))
    assert r.final_text == "flag{base58_wins}"
    assert r.steps[0].codec == "base58"


# --- classical ciphers --------------------------------------------------------


def test_caesar_shift_auto_chains_when_it_reveals_english():
    r = auto_decode(_rotn(b"the secret flag is right here", 5).decode())
    assert r.final_text == "the secret flag is right here"
    assert r.steps[0].codec.startswith("rot")


def test_morse_decode():
    assert morse_decode(b".... . .-.. .-.. ---") == b"HELLO"


def test_morse_auto_chains():
    r = auto_decode(".... . .-.. .-.. --- / .-- --- .-. .-.. -..")
    assert r.steps and r.steps[0].codec == "morse"
    assert r.final_text == "HELLO WORLD"


def test_atbash_is_ranked_candidate():
    cipher = _atbash(b"the quick brown fox")
    cands = {c.cipher for c in cipher_candidates(cipher)}
    assert "atbash" in cands


def test_a1z26_candidate():
    cands = {c.cipher: c.preview for c in cipher_candidates(b"6 12 1 7")}
    assert cands.get("a1z26") == "flag"


def test_cipher_candidates_ranked_by_readability():
    cipher = _rotn(b"this is a readable english sentence", 7)
    top = cipher_candidates(cipher)[0]
    assert top.cipher == "rot19"  # 26-7 recovers the plaintext
    assert "readable english" in top.preview


# --- multi-byte XOR -----------------------------------------------------------


def test_xor_known_key_via_option():
    ct = xor_multibyte(b"flag{xor_with_a_key}", b"S3C")
    r = auto_decode(ct, xor_key="S3C")
    assert r.final_text == "flag{xor_with_a_key}"
    assert r.steps[0].codec.startswith("xor(")


def test_xor_guess_single_and_multibyte_keys():
    for key in (b"K", b"KEY", b"l33t"):
        ct = xor_multibyte(b"flag{xor_key_recovered_by_crib}", key)
        guessed = xor_guess_key(ct)
        assert guessed is not None
        assert xor_multibyte(ct, guessed) == b"flag{xor_key_recovered_by_crib}"


def test_xor_guess_surfaced_as_suggestion():
    ct = xor_multibyte(b"flag{guess_me}", b"AB")
    r = auto_decode(ct)
    assert any("xor-key" in s for s in r.suggestions)


# --- equivalent Linux commands ------------------------------------------------


def test_equivalent_command_for_base64_step():
    r = auto_decode(base64.b64encode(b"flag{eq}").decode())
    assert r.steps[0].equivalent is not None
    assert "base64 -d" in r.steps[0].equivalent


def test_equivalent_command_for_hex_step():
    import binascii

    r = auto_decode(binascii.hexlify(b"flag{hx}").decode())
    assert "xxd -r -p" in r.steps[0].equivalent


def test_equivalent_command_for_compression_is_a_pipe_hint():
    blob = base64.b64encode(bz2.compress(b"flag{bz}")).decode()
    r = auto_decode(blob)
    bz = next(s for s in r.steps if s.codec == "bzip2")
    assert bz.equivalent and "bzip2 -d" in bz.equivalent


# --- keyed artifacts: named, never fake-decoded -------------------------------


def test_jwt_is_flagged_not_decoded():
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWRtaW4ifQ.c2lnbmF0dXJlX2hlcmU"
    r = auto_decode(jwt)
    assert r.key_needed is not None and r.key_needed.kind == "JWT"
    assert not r.steps  # we did not peel it


def test_pem_block_is_flagged():
    k = detect_key_needed(b"-----BEGIN PGP MESSAGE-----\nhQEMA\n-----END PGP MESSAGE-----")
    assert k is not None and "PGP" in k.kind


def test_high_entropy_ciphertext_is_flagged_not_xored():
    import os

    blob = os.urandom(32)  # 32 bytes, multiple of 8, high entropy
    k = detect_key_needed(blob)
    # urandom is essentially max-entropy, so this should trip the ciphertext heuristic.
    assert k is not None and "ciphertext" in k.kind


def test_result_is_json_clean_with_new_fields():
    data = dataclasses.asdict(auto_decode("6 12 1 7"))
    assert "cipher_candidates" in data and "key_needed" in data


# --- regression: plain text and existing behaviour untouched ------------------


def test_plain_text_still_left_alone():
    r = auto_decode("the quick brown fox jumps over the lazy dog")
    assert r.steps == []
    assert r.final_text == "the quick brown fox jumps over the lazy dog"
    assert r.key_needed is None
