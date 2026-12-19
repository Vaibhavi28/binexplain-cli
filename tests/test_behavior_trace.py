"""Plain-language runtime trace (`binexplain trace`).

Two layers, like every other phase:
* **pure unit** — parse + translate on captured strace/ltrace lines (no tools, no target),
  plus the cross-tool highlight de-dup and the never-fail floor;
* **integration** — a gcc binary that opens a file AND compares a constant, asserting the
  merged plain-language timeline names BOTH (gcc + strace + ltrace gated).
"""

from __future__ import annotations

import dataclasses
import json
import shutil

import pytest

from core.behavior import TraceOptions, TraceReport, run_trace
from core.behavior.behavior import _merge_highlights
from core.behavior.parse import parse_trace
from core.behavior.translate import translate

from .conftest import _compile, requires_gcc

requires_strace = pytest.mark.skipif(shutil.which("strace") is None, reason="strace not installed")
requires_ltrace = pytest.mark.skipif(shutil.which("ltrace") is None, reason="ltrace not installed")


def _events(tool: str, lines: list[str]):
    return translate(parse_trace(tool, lines))


# --- pure: strace translation ----------------------------------------------------------

def test_strace_file_open_is_a_flag_highlight():
    (ev,) = _events("strace", ['155853 openat(AT_FDCWD, "flag.txt", O_RDONLY) = 3'])
    assert ev.category == "flag_file"
    assert ev.highlight is True
    assert "flag.txt" in ev.sentence


def test_strace_first_execve_is_skipped_as_the_launch():
    # The first execve is the target launching itself (noise); the child execve is "ran a cmd".
    evs = _events(
        "strace",
        [
            '155853 execve("./t", ["./t"], 0x7ff /* 1 vars */) = 0',
            '155854 execve("/bin/sh", ["sh", "-c", "/bin/echo win"], 0x7ff /* 1 vars */) = 0',
        ],
    )
    launch, child = evs
    assert launch.noise is True
    assert child.category == "exec" and child.highlight is True
    assert "/bin/echo win" in child.sentence


def test_strace_stdin_read_is_input():
    (ev,) = _events("strace", ['155853 read(0, "letmein\\n", 4096) = 8'])
    assert ev.category == "input" and ev.highlight is True
    assert "standard input" in ev.sentence


def test_strace_connect_names_host_and_port():
    (ev,) = _events(
        "strace",
        ['155853 connect(3, {sa_family=AF_INET, sin_port=htons(1337), '
         'sin_addr=inet_addr("1.2.3.4")}, 16) = 0'],
    )
    assert ev.category == "network" and ev.highlight is True
    assert "1.2.3.4" in ev.sentence and "1337" in ev.sentence


def test_strace_loader_noise_is_hidden():
    lib_line = '1 openat(AT_FDCWD, "/usr/lib/x86_64-linux-gnu/libc.so.6", O_RDONLY) = 3'
    lib = _events("strace", [lib_line])
    elf = _events("strace", ['1 read(3, "\\177ELF\\2\\1\\1\\3", 832) = 832'])
    assert lib[0].noise is True and lib[0].highlight is False
    assert elf[0].noise is True


# --- pure: ltrace translation ----------------------------------------------------------

def test_ltrace_strcmp_is_a_compare_with_both_operands():
    (ev,) = _events("ltrace", ['strcmp("hunter2", "secret123") = -1'])
    assert ev.category == "compare" and ev.highlight is True
    assert "hunter2" in ev.sentence and "secret123" in ev.sentence


def test_ltrace_system_is_command_execution():
    (ev,) = _events("ltrace", ['system("/bin/cat flag.txt" <no return ...>'])
    assert ev.category == "exec" and ev.highlight is True
    assert "/bin/cat flag.txt" in ev.sentence


def test_ltrace_getenv_flaggy_name_is_highlighted():
    (ev,) = _events("ltrace", ['getenv("FLAG") = nil'])
    assert ev.category == "env" and ev.highlight is True


def test_ltrace_unknown_call_is_shown_plainly_not_dropped():
    (ev,) = _events("ltrace", ['strlen("abc") = 3'])
    assert ev.noise is False and "strlen" in ev.sentence


# --- pure: cross-tool merge ------------------------------------------------------------

def test_highlights_dedupe_the_same_file_open_across_tools():
    evs = _events("strace", ['1 openat(AT_FDCWD, "flag.txt", O_RDONLY) = 3'])
    evs += _events("ltrace", ['fopen("flag.txt", "r") = 0x555000'])
    highs = _merge_highlights(evs)
    opens = [h for h in highs if "flag.txt" in h.sentence]
    assert len(opens) == 1  # one open, not two


def test_highlights_are_ranked_exec_before_input():
    evs = _events("strace", ['1 read(0, "x", 10) = 1'])
    evs += _events(
        "strace",
        [
            '1 execve("./t", ["./t"], 0x0 /* 1 vars */) = 0',
            '1 execve("/bin/sh", ["sh", "-c", "id"], 0x0 /* 1 vars */) = 0',
        ],
    )
    highs = _merge_highlights(evs)
    assert highs[0].category == "exec"


# --- never-fail floor (principle 6) ----------------------------------------------------

def test_report_is_total_and_json_clean_on_non_elf(text_file):
    report = run_trace(str(text_file))
    assert isinstance(report, TraceReport)
    assert report.notes  # an honest explanation, never silence
    json.dumps(dataclasses.asdict(report))  # must serialize


def test_report_is_total_on_bogus_path():
    report = run_trace("/nonexistent/zzz/nope")
    assert isinstance(report, TraceReport)
    json.dumps(dataclasses.asdict(report))


def test_skipping_both_tracers_still_returns_a_valid_report(text_file):
    report = run_trace(str(text_file), TraceOptions(want_strace=False, want_ltrace=False))
    assert report.ran is False
    assert any("No tracer" in n or "skipped" in n for n in report.notes)
    json.dumps(dataclasses.asdict(report))


# --- integration: the task's acceptance test -------------------------------------------

_FOPEN_STRCMP_C = r"""
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
int main(void){
    char buf[64];
    FILE *f = fopen("secret.txt", "r");   /* names the file */
    if (f) { fgets(buf, 64, f); fclose(f); }
    if (!fgets(buf, 64, stdin)) return 1;
    buf[strcspn(buf, "\n")] = 0;
    if (strcmp(buf, "hunter2") == 0) { system("/bin/echo win"); }  /* compares a constant */
    else puts("nope");
    return 0;
}
"""


@requires_gcc
@requires_strace
@requires_ltrace
def test_timeline_names_both_the_file_and_the_compared_string(tmp_path):
    target = _compile(tmp_path, "fscmp", _FOPEN_STRCMP_C, ["-no-pie", "-w"])
    if target is None:
        pytest.skip("could not compile fixture")
    report = run_trace(str(target), TraceOptions(stdin_data=b"hunter2\n", timeout=15.0))

    assert report.ran is True
    timeline_text = " ".join(e.sentence for e in report.timeline)
    assert "secret.txt" in timeline_text  # the file it opened
    assert "hunter2" in timeline_text  # the fixed string it compared against

    # Those two are also surfaced as leading highlights (the lines that matter).
    highlight_text = " ".join(e.sentence for e in report.highlights)
    assert "secret.txt" in highlight_text
    assert "hunter2" in highlight_text
    # And it ran a command after the match.
    assert any(e.category == "exec" for e in report.highlights)
