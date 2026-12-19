"""Orchestrate the plain-language runtime trace.

Public entry point: :func:`run_trace`. It runs the target under whichever of strace / ltrace
is present, translates each observed call to a layman sentence, merges the two into one
timeline, and leads with the lines that matter for CTF (command execution, password compares,
network, flag-shaped file opens, input).

Total and honest (CLAUDE.md principle 6): a missing tracer, a static binary ltrace cannot
attach to, a non-ELF / unexecutable target, a crash, or a timeout each degrade to a valid
report with a plain explanation in ``notes`` — never a crash, never a hang, never empty.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .capabilities import probe_tracers
from .models import TraceEvent, TraceReport, TracerRun
from .parse import parse_trace
from .runners import run_tracer
from .translate import translate

_CRASH_RE = re.compile(r"(?:killed by|exited with signal|\+\+\+ killed by)\s*(SIG\w+)")
_NO_ATTACH_RE = re.compile(r"Couldn't find \.dynsym or \.dynstr|no \.dynsym")


@dataclass
class TraceOptions:
    stdin_data: bytes = b""
    timeout: float = 10.0
    want_strace: bool = True
    want_ltrace: bool = True


_UNAVAILABLE_HINT = {
    "strace": "strace not installed (apt-get install strace) — syscalls not traced",
    "ltrace": "ltrace not installed (apt-get install ltrace) — library calls not traced",
}


def _run_one(tool: str, path: str, opts: TraceOptions) -> tuple[TracerRun, list[TraceEvent]]:
    tracers = probe_tracers()
    tool_path = tracers.get(tool)
    run = TracerRun(tool=tool, available=tool_path is not None)

    if tool_path is None:
        run.note = _UNAVAILABLE_HINT[tool]
        return run, []

    raw = run_tracer(
        tool_path, tool, path, stdin_data=opts.stdin_data, timeout=opts.timeout
    )
    run.ran = raw.ran
    run.exit_code = raw.exit_code
    run.signal_name = raw.signal_name
    run.timed_out = raw.timed_out
    run.raw_lines = raw.lines
    run.raw_truncated = raw.truncated

    events = translate(parse_trace(tool, raw.lines))
    run.event_count = sum(1 for e in events if not e.noise)
    run.attached = run.event_count > 0

    if not run.attached:
        stderr = raw.tool_stderr or ""
        if _NO_ATTACH_RE.search(stderr):
            run.note = (
                f"{tool} could not attach — the binary is statically linked / has no dynamic "
                "symbols, so there are no library calls to trace. (strace still sees syscalls.)"
            )
        elif raw.error:
            run.note = raw.error
        elif raw.timed_out:
            run.note = f"{tool} run hit the {opts.timeout:g}s timeout before producing records."
        else:
            first = stderr.strip().splitlines()[0] if stderr.strip() else ""
            detail = f" ({first})" if first else ""
            run.note = f"{tool} produced no records{detail}."
    return run, events


def _merge_highlights(events: list[TraceEvent]) -> list[TraceEvent]:
    """Cross-tool highlights, de-duplicated by key (the same file open seen by both strace
    and ltrace collapses to one), then ranked by importance and program order."""
    best: dict[str, TraceEvent] = {}
    for e in events:
        if not e.highlight or e.noise:
            continue
        cur = best.get(e.key)
        if cur is None or len(e.sentence) > len(cur.sentence):
            best[e.key] = e
    return sorted(best.values(), key=lambda e: (e.priority, e.seq))


def _crash_note(tool: str, lines: list[str]) -> str | None:
    for ln in lines:
        m = _CRASH_RE.search(ln)
        if m is not None:
            return f"The program crashed ({m.group(1)}) during the {tool} run."
    return None


def run_trace(path: str, options: TraceOptions | None = None) -> TraceReport:
    """Run ``path`` under the available tracers and return a plain-language report."""
    opts = options or TraceOptions()
    report = TraceReport(path=path)

    all_events: list[TraceEvent] = []
    seen_crash = False
    for tool, want in (("strace", opts.want_strace), ("ltrace", opts.want_ltrace)):
        if not want:
            report.notes.append(f"{tool} skipped at the user's request.")
            continue
        run, events = _run_one(tool, path, opts)
        setattr(report, tool, run)
        all_events.extend(events)
        if run.ran:
            report.ran = True
        if run.note:
            report.notes.append(run.note)
        if run.raw_truncated:
            report.notes.append(
                f"{tool} output was long and was truncated to keep the read fast."
            )
        if not seen_crash:
            cn = _crash_note(tool, run.raw_lines)
            if cn is not None:
                report.notes.append(cn)
                seen_crash = True

    # Plain timeline: drop housekeeping noise; order by program progress, library-level
    # calls (ltrace) before the syscalls they drive (strace) at the same step.
    tool_rank = {"ltrace": 0, "strace": 1}
    report.timeline = sorted(
        (e for e in all_events if not e.noise),
        key=lambda e: (e.seq, tool_rank.get(e.tool, 2)),
    )
    report.highlights = _merge_highlights(all_events)
    report.summary = [e.sentence for e in report.highlights]

    if not report.ran:
        report.notes.insert(
            0, "No tracer could run — install strace and/or ltrace to trace this binary."
        )
    elif not report.timeline:
        report.notes.insert(
            0,
            "The program ran but made no notable calls we could translate — it may exit "
            "immediately, need command-line arguments, or do its work without libc/syscalls "
            "we watch. Try --raw to see everything, or feed input with --stdin.",
        )
    return report
