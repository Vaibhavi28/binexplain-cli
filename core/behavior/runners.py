"""Run the target once under a tracer, boxed and bounded.

We do NOT write a tracer (CLAUDE.md principle 1) — we drive strace / ltrace as subprocesses.
Every run reuses the EXISTING Phase-3 sandbox (:func:`core.dynamic.sandbox.run_sandboxed`):
fresh temp cwd, resource limits, own process session, hard wall-clock kill. The tracer is
``argv[0]`` and the target is the last argument; the tracer writes its log to a private
``-o <file>`` inside the sandbox cwd, so it never mixes with the target's own stdout/stderr
(which the sandbox captures separately).

Honesty / never-hang (principle 6): optional stdin is fed in; with none, the sandbox closes
stdin so an input-waiting target hits EOF instead of blocking, and the wall-clock kill is the
backstop. A missing tracer, an unexecutable target, a crash, or a timeout all come back as a
:class:`TracerRaw` of facts — never an exception.
"""

from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass, field

from core.dynamic.sandbox import SandboxLimits, run_sandboxed

# strace: a curated syscall set keeps the log small and focused on what matters for CTF.
# ``-f`` follows forks so an execve into a child (system() -> the shell -> the command) is
# captured — that IS "ran a command".
_STRACE_ARGS = [
    "-f",
    "-e",
    "trace=open,openat,openat2,creat,read,pread64,write,pwrite64,"
    "execve,execveat,socket,connect,bind,listen,accept,accept4,"
    "sendto,recvfrom,unlink,unlinkat,rename,renameat,chmod,symlink",
]
# ltrace: NO ``-f`` (following system() into the shell floods the log with the shell's own
# malloc/strcmp spam) and NO ``-e`` (whitelists are brittle across ltrace builds). The
# target's own PLT calls are already clean and complete.
_LTRACE_ARGS: list[str] = []

_TRACE_FILE = ".binexplain.trace"
_READ_CAP = 512 * 1024  # bytes of the trace log we read back
_LINE_CAP = 5000  # max trace lines we keep


@dataclass
class TracerRaw:
    """Raw facts from one tracer run (pre-parse)."""

    tool: str
    ran: bool = False
    lines: list[str] = field(default_factory=list)
    truncated: bool = False
    exit_code: int | None = None
    signal_name: str | None = None
    timed_out: bool = False
    tool_stderr: str = ""  # the tracer's OWN stderr (e.g. ltrace "Couldn't find .dynsym")
    error: str | None = None  # we never even got the tracer to run


def _tracer_args(tool: str) -> list[str]:
    return _STRACE_ARGS if tool == "strace" else _LTRACE_ARGS


def run_tracer(
    tool_path: str,
    tool_name: str,
    target: str,
    *,
    stdin_data: bytes = b"",
    timeout: float = 10.0,
) -> TracerRaw:
    """Run ``target`` once under ``tool_path`` and return its (capped) trace log + facts."""
    target_abs = os.path.abspath(target)
    out = TracerRaw(tool=tool_name)

    # Keep CPU-time a touch above the wall clock so the wall-clock guard, not SIGXCPU, is the
    # usual stop; bound the trace file so a chatty target cannot fill the disk.
    limits = SandboxLimits(
        cpu_s=max(2, int(timeout) + 2),
        wall_timeout_s=timeout,
        file_size_mb=64,
    )

    with tempfile.TemporaryDirectory(prefix="binexplain-trace-") as cwd:
        trace_path = os.path.join(cwd, _TRACE_FILE)
        argv = [tool_path, *_tracer_args(tool_name), "-o", trace_path, target_abs]
        outcome = run_sandboxed(
            argv,
            stdin_data=stdin_data,
            limits=limits,
            aslr_off=False,  # layout does not matter for behaviour; keep it simple
            cwd=cwd,
            # argv[0] is the trusted tracer (strace/ltrace); it must fork to launch the
            # target, so skip the fork cap (it would EAGAIN the tracer). The target is still
            # bounded by CPU/AS/FSIZE + the wall-clock kill.
            harden_procs=False,
        )
        out.ran = True
        out.exit_code = outcome.exit_code
        out.signal_name = outcome.signal_name
        out.timed_out = outcome.timed_out
        out.tool_stderr = outcome.stderr

        if outcome.signal_name is not None and outcome.exit_code is None and not outcome.timed_out:
            # The tracer itself (argv[0]) was killed before it could run the target.
            if not os.path.exists(trace_path):
                out.error = f"{tool_name} was killed by {outcome.signal_name}"

        try:
            with open(trace_path, "rb") as fh:
                data = fh.read(_READ_CAP + 1)
        except OSError:
            data = b""  # no log written; the tracer's own stderr carries the reason

        truncated = len(data) > _READ_CAP
        text = data[:_READ_CAP].decode("utf-8", "replace")
        lines = [ln for ln in text.splitlines() if ln.strip()]
        if len(lines) > _LINE_CAP:
            lines = lines[:_LINE_CAP]
            truncated = True
        out.lines = lines
        out.truncated = truncated

    return out
