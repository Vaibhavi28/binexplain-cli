"""Encoded-content detection (feature 3): scanning a binary's strings for encoded/keyed
content and surfacing each with an address, a plain-language note, and a decode command.
"""

from __future__ import annotations

import base64
import dataclasses

from core.decode import scan_encoded
from core.decode.models import EncodedFinding


def _entries(*pairs):
    return [{"string": s, "vaddr": a} for s, a in pairs]


def test_scan_finds_base64_with_decoded_preview():
    blob = base64.b64encode(b"flag{found_in_the_binary}").decode()
    findings = scan_encoded(_entries((blob, 0x2010)))
    assert findings
    f = findings[0]
    assert f.encoding == "base64" and f.vaddr == 0x2010
    assert f.decoded_preview == "flag{found_in_the_binary}"
    assert f.confidence == "high"
    assert f"decode '{blob}'" in f.command


def test_scan_finds_base32():
    blob = base64.b32encode(b"flag{base32_in_binary}").decode()
    f = scan_encoded(_entries((blob, 0x3000)))
    assert any(x.encoding == "base32" for x in f)


def test_scan_finds_hex():
    import binascii

    blob = binascii.hexlify(b"flag{hex_in_binary}").decode()
    f = scan_encoded(_entries((blob, 0x4000)))
    assert any(x.encoding == "hex" for x in f)


def test_scan_flags_jwt_as_needs_key():
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWRtaW4ifQ.c2lnbmF0dXJlX3ZhbHVl"
    f = scan_encoded(_entries((jwt, 0x5000)))
    assert f and f[0].encoding == "JWT" and f[0].needs_key is True
    assert f[0].command is None  # we never hand out a decode command for a keyed artifact


def test_scan_ignores_ordinary_strings():
    plain = _entries(("/bin/sh", 0x1000), ("Enter your name: ", 0x1010), ("%s\n", 0x1020))
    assert scan_encoded(plain) == []


def test_scan_accepts_tuples_and_plain_strings():
    blob = base64.b64encode(b"flag{tuple_input}").decode()
    assert scan_encoded([(blob, 0x9)])[0].vaddr == 0x9
    assert scan_encoded([blob])[0].encoding == "base64"


def test_scan_dedupes_and_ranks_needs_key_last_within_tier():
    b64 = base64.b64encode(b"flag{aaaaaaaaaaaa}").decode()
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJhIjoiYiJ9.c2lnX3ZhbHVlX2hlcmVf"
    findings = scan_encoded(_entries((b64, 1), (b64, 2), (jwt, 3)))
    encs = [f.encoding for f in findings]
    # both are "high" confidence; the decodable base64 should sort ahead of the keyed JWT
    assert encs.count("base64") == 1  # de-duplicated
    assert encs.index("base64") < encs.index("JWT")


def test_scan_never_raises_on_garbage():
    bad = [{"nope": 1}, None, 123, {"string": None}, ("x",), ""]
    assert scan_encoded(bad) == []


def test_finding_is_json_clean():
    blob = base64.b64encode(b"flag{json}").decode()
    data = dataclasses.asdict(scan_encoded(_entries((blob, 0x10)))[0])
    assert set(data) >= {"value", "encoding", "confidence", "vaddr", "command", "needs_key"}


def test_scan_respects_max_findings():
    many = _entries(*[(base64.b64encode(f"flag{{n{i}aaaa}}".encode()).decode(), i)
                      for i in range(40)])
    assert len(scan_encoded(many, max_findings=5)) == 5


def test_encoded_finding_dataclass_defaults():
    f = EncodedFinding(value="x", encoding="base64")
    assert f.confidence == "medium" and f.needs_key is False
