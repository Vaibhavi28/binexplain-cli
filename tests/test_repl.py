"""Phase 6 REPL — command dispatch + ghost-text (Feature 4).

Tests the dispatch and suggestion *logic* (per the task: not the interactive TTY). The
pure ghost-text engine is exercised with lightweight fakes; dispatch is exercised both on
fakes and, where an engine/gcc is present, on a real compiled binary.
"""

from __future__ import annotations

import base64
import hashlib
import shutil
from dataclasses import dataclass, field

import pytest

from core.repl import ReplSession, dispatch, suggest_next

from .conftest import _compile, requires_engine, requires_gcc

# --- ghost-text suggestion engine (pure) ---------------------------------------


@dataclass
class _Cand:
    archetype: str
    confidence: str = "medium"


@dataclass
class _Classification:
    candidates: list = field(default_factory=list)


@dataclass
class _Func:
    is_win_target: bool = False
    fmt_sinks: list = field(default_factory=list)


@dataclass
class _Explain:
    functions: list = field(default_factory=list)
    overview: list = field(default_factory=list)
    notes: list = field(default_factory=list)


def test_suggest_starts_with_recon():
    s = ReplSession(path="x")
    assert suggest_next(s) == ("recon", "start with static recon")


def test_suggest_solve_after_format_string_sink():
    s = ReplSession(path="x")
    s.history.append("recon")
    s.report = object()
    s.explain_report = _Explain(functions=[_Func(fmt_sinks=[0x401234])])
    cmd, reason = suggest_next(s)
    assert cmd == "solve" and "format-string" in reason


def test_suggest_solve_for_solvable_top_archetype():
    s = ReplSession(path="x")
    s.history.append("recon")
    s.report = object()
    s.classification = _Classification(candidates=[_Cand("ret2win")])
    cmd, reason = suggest_next(s)
    assert cmd == "solve" and "ret2win" in reason


def test_suggest_explain_when_nothing_solvable_yet():
    s = ReplSession(path="x")
    s.history.append("recon")
    s.report = object()
    s.classification = _Classification(candidates=[_Cand("none", "low")])
    assert suggest_next(s) == ("explain", "read a plain-language walkthrough of the code")


def test_suggest_exhausts_to_none():
    s = ReplSession(path="x")
    s.history += ["recon", "explain", "solve"]
    s.report = object()
    s.classification = _Classification(candidates=[_Cand("none")])
    assert suggest_next(s) is None


# --- dispatch (no binary needed) -----------------------------------------------


def test_dispatch_help_and_quit():
    s = ReplSession(path="x")
    assert dispatch(s, "help").lines
    assert dispatch(s, "quit").exit is True
    assert dispatch(s, "exit").exit is True


def test_dispatch_blank_is_noop():
    s = ReplSession(path="x")
    r = dispatch(s, "   ")
    assert r.ok and r.lines == []


def test_dispatch_unknown_command_survives():
    s = ReplSession(path="x")
    r = dispatch(s, "frobnicate")
    assert not r.ok and "unknown command" in r.error
    assert "frobnicate" not in s.history  # only real commands are recorded


def test_dispatch_decode():
    s = ReplSession(path="x")
    r = dispatch(s, "decode " + base64.b64encode(b"flag{repl}").decode())
    assert any("flag{repl}" in line for line in r.lines)


def test_dispatch_identify():
    s = ReplSession(path="x")
    r = dispatch(s, "identify " + hashlib.md5(b"x").hexdigest())
    assert any("MD5" in line for line in r.lines)


def test_dispatch_decode_requires_argument():
    s = ReplSession(path="x")
    r = dispatch(s, "decode")
    assert not r.ok and "usage" in r.error


# --- dispatch against a real binary (engine/gcc) -------------------------------

_REPL_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
void win(void){ system("/bin/sh"); }
void vuln(void){ char buf[64]; char in[256]; scanf("%s", in); strcpy(buf, in); }
int main(void){ setvbuf(stdout,0,2,0); puts("hi"); vuln(); return 0; }
"""


@pytest.fixture(scope="module")
def repl_bin(tmp_path_factory):
    if shutil.which("gcc") is None:
        pytest.skip("gcc not available")
    tmp = tmp_path_factory.mktemp("repl")
    binp = _compile(tmp, "rp", _REPL_C, ["-fno-stack-protector", "-no-pie", "-w"])
    if binp is None:
        pytest.skip("could not compile repl fixture")
    return str(binp)


@requires_engine
@requires_gcc
def test_dispatch_recon_loads_once_and_caches(repl_bin):
    s = ReplSession(path=repl_bin, fire=False)
    r1 = dispatch(s, "recon")
    assert r1.ok and r1.lines
    report_id = id(s.report)
    dispatch(s, "recon")  # second call must reuse the cached report, not reload
    assert id(s.report) == report_id
    assert s.history.count("recon") == 2


@requires_engine
@requires_gcc
def test_dispatch_explain_and_classify(repl_bin):
    s = ReplSession(path=repl_bin, fire=False)
    assert dispatch(s, "classify").ok  # classify auto-runs recon first
    assert s.report is not None
    rex = dispatch(s, "explain")
    assert rex.ok and rex.lines
    # a win() is present, so ghost-text should push toward solve
    nxt = suggest_next(s)
    assert nxt is not None and nxt[0] == "solve"
