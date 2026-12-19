"""A thin, boxed gdb-batch driver shared by the crash tracer and the win-probe.

We stand on gdb rather than reimplement a debugger (CLAUDE.md principle 1). gdb runs the
inferior as *its own child*, which is exactly what Yama ``ptrace_scope=1`` permits, and
gdb disables ASLR for the inferior by default — so observed addresses match the static
facts. The inferior inherits the same ``setrlimit`` box as the plain sandbox (gdb is our
child; limits set in its pre-exec carry across to the inferior it forks).

The driver is deliberately dumb: it feeds a list of gdb commands in ``-batch`` mode and
returns the combined output as text. The callers own the parsing.
"""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import tempfile
from dataclasses import dataclass

from .sandbox import SandboxLimits, _make_preexec


@dataclass
class GdbRun:
    ran: bool  # gdb itself launched
    timed_out: bool  # our wall-clock guard fired
    output: str  # combined stdout+stderr of the gdb session
    detail: str | None = None  # why it did not run, if ran is False


def gdb_available() -> bool:
    return shutil.which("gdb") is not None


def run_gdb(
    path: str,
    commands: list[str],
    *,
    stdin_data: bytes = b"",
    timeout: float = 10.0,
    disable_aslr: bool = True,
    limits: SandboxLimits | None = None,
) -> GdbRun:
    """Run ``gdb -batch`` on ``path`` with ``commands`` and return its output.

    ``stdin_data`` is written to a temp file and fed to the inferior via a ``run <``
    redirect embedded by the caller (callers that need stdin include ``run`` themselves;
    the path to the stdin file is substituted for the literal token ``{STDIN}``). Never
    raises for an ordinary failure — a missing gdb or a timeout comes back on the struct.
    """
    gdb = shutil.which("gdb")
    if gdb is None:
        return GdbRun(ran=False, timed_out=False, output="", detail="gdb not on PATH")

    limits = limits or SandboxLimits()

    # The inferior runs with cwd set to our temp dir (a fresh, throwaway cwd for the
    # untrusted target). A *relative* binary path would resolve against that temp dir and
    # fail to load, so anchor it to an absolute path first. This is the dynamic-path bug
    # that silently broke the offset-finder whenever it was handed a relative path.
    path = os.path.abspath(path)

    with tempfile.TemporaryDirectory(prefix="binexplain-gdb-") as tmp:
        stdin_path = os.path.join(tmp, "stdin.bin")
        with open(stdin_path, "wb") as fh:
            fh.write(stdin_data)

        preamble = [
            "set pagination off",
            "set confirm off",
            "set height 0",
            "set width 0",
            f"set disable-randomization {'on' if disable_aslr else 'off'}",
            # Do not stall on debuginfod network fetches in a batch run.
            "set debuginfod enabled off",
        ]
        argv = [gdb, "-q", "-nx", "-batch"]
        for cmd in [*preamble, *commands]:
            argv += ["-ex", cmd.replace("{STDIN}", stdin_path)]
        argv.append(path)

        # Empty DEBUGINFOD_URLS stops gdb trying to fetch debuginfo over the network
        # (noise + latency in a batch run); the rest of the environment is inherited.
        env = {**os.environ, "DEBUGINFOD_URLS": ""}
        try:
            proc = subprocess.Popen(  # noqa: S603  fixed gdb argv; inferior is boxed by rlimits
                argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                cwd=tmp,
                env=env,
                preexec_fn=_make_preexec(limits, harden_procs=False),
                close_fds=True,
            )  # binary pipe: the inferior can print arbitrary non-UTF-8 bytes onto this
        except OSError as exc:
            return GdbRun(ran=False, timed_out=False, output="", detail=f"gdb failed: {exc}")

        timed_out = False
        raw = b""
        try:
            raw, _ = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                proc.kill()
            try:
                raw, _ = proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                raw = b""

    # Decode defensively: inferior stdout is mixed into this stream and may carry raw
    # payload bytes, so never let a stray byte raise (it broke the tracer otherwise).
    out = (raw or b"").decode("utf-8", "replace")
    return GdbRun(ran=True, timed_out=timed_out, output=out)
