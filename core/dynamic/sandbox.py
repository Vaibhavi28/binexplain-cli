"""Sandboxed execution of an UNTRUSTED target binary.

Phase 3 is the one place BinExplain runs the binary (the web product never does). The
target is attacker-authored, so every run is boxed in:

* a **fresh temp cwd** (a relative ``open("flag")`` or a dropped file can't touch ours);
* **resource limits** via ``setrlimit`` in a pre-exec hook — CPU seconds, address space,
  max file size, no core dumps — so a runaway target cannot exhaust the host;
* its **own process session** (``setsid``) so a hard wall-clock timeout kills the whole
  group, not just the leader (a target that forks still gets cleaned up);
* **bounded output**: stdout/stderr go to temp files capped by ``RLIMIT_FSIZE``, and only
  a snapshot is read back — unbounded output can neither fill memory nor the disk.

Optionally ASLR is turned off per-process with ``setarch -R`` (needs no privilege) so
addresses observed here line up with the static facts.

This module has no opinion about *why* we run the target; it returns a
:class:`~core.dynamic.models.RunOutcome` of pure facts.
"""

from __future__ import annotations

import os
import resource
import shutil
import signal
import subprocess
import tempfile
import time
from dataclasses import dataclass

from .models import RunOutcome

# Signals that mean the program faulted (as opposed to a clean or externally-killed exit).
_FAULT_SIGNALS = {
    signal.SIGSEGV,
    signal.SIGBUS,
    signal.SIGILL,
    signal.SIGABRT,
    signal.SIGFPE,
    signal.SIGSYS,
}


@dataclass(frozen=True)
class SandboxLimits:
    cpu_s: int = 5  # RLIMIT_CPU hard backstop (SIGKILL past this)
    address_space_mb: int = 2048  # RLIMIT_AS — cap mmap/heap blowups
    file_size_mb: int = 16  # RLIMIT_FSIZE — bounds captured output files
    wall_timeout_s: float = 5.0  # our own wall-clock kill (handles sleeping targets)
    output_cap: int = 64 * 1024  # bytes kept per stream in the snapshot


def _signal_name(num: int) -> str:
    try:
        return signal.Signals(num).name
    except ValueError:
        return f"SIG{num}"


def _make_preexec(limits: SandboxLimits):
    """Build the child-side pre-exec hook that boxes the target in.

    Runs after fork, before exec, in the child. Sets a new session (so the whole group
    is killable) and installs resource limits inherited across the exec.
    """

    def _preexec() -> None:  # pragma: no cover - runs only in the forked child
        os.setsid()
        cpu = limits.cpu_s
        resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))
        a_s = limits.address_space_mb * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (a_s, a_s))
        fs = limits.file_size_mb * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_FSIZE, (fs, fs))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))  # no core dumps

    return _preexec


def _read_capped(path: str, cap: int) -> tuple[str, bool]:
    try:
        with open(path, "rb") as fh:
            data = fh.read(cap + 1)
    except OSError:
        return "", False
    truncated = len(data) > cap
    return data[:cap].decode("utf-8", "replace"), truncated


def _kill_group(proc: subprocess.Popen) -> None:
    for sig in (signal.SIGKILL,):
        try:
            os.killpg(proc.pid, sig)
        except (ProcessLookupError, PermissionError):
            try:
                proc.kill()
            except ProcessLookupError:
                pass


def run_sandboxed(
    argv: list[str],
    *,
    stdin_data: bytes = b"",
    limits: SandboxLimits | None = None,
    aslr_off: bool = True,
    cwd: str | None = None,
) -> RunOutcome:
    """Run ``argv`` once in the sandbox and report what it did (all facts).

    ``argv[0]`` is the target path. When ``aslr_off`` and ``setarch`` is available the
    target is wrapped in ``setarch -R`` so its layout is reproducible. Never raises for
    an ordinary failure: a missing/again-unexecutable target comes back as a
    :class:`RunOutcome` carrying the error signal, not an exception.
    """
    limits = limits or SandboxLimits()
    target_argv = list(argv)
    # The target runs in a fresh temp cwd (see below), so a relative argv[0] would resolve
    # against that temp dir and fail to exec. Anchor it to an absolute path — same
    # dynamic-path bug the gdb runner had to fix for the offset-finder.
    if target_argv and not os.path.isabs(target_argv[0]) and os.sep in target_argv[0]:
        target_argv[0] = os.path.abspath(target_argv[0])

    used_aslr_off = False
    if aslr_off:
        setarch = shutil.which("setarch")
        if setarch is not None:
            target_argv = [setarch, "-R", *target_argv]
            used_aslr_off = True

    outcome = RunOutcome(
        argv=list(argv), stdin_len=len(stdin_data), aslr_off=used_aslr_off
    )

    tmp_cwd_ctx = None
    if cwd is None:
        tmp_cwd_ctx = tempfile.TemporaryDirectory(prefix="binexplain-sbx-")
        cwd = tmp_cwd_ctx.name

    out_path = os.path.join(cwd, ".binexplain.stdout")
    err_path = os.path.join(cwd, ".binexplain.stderr")
    start = time.monotonic()
    try:
        with open(out_path, "wb") as out_fh, open(err_path, "wb") as err_fh:
            try:
                proc = subprocess.Popen(  # noqa: S603  untrusted target; that is the point — it is boxed
                    target_argv,
                    stdin=subprocess.PIPE,
                    stdout=out_fh,
                    stderr=err_fh,
                    cwd=cwd,
                    preexec_fn=_make_preexec(limits),
                    close_fds=True,
                )
            except OSError as exc:
                outcome.stderr = f"failed to execute: {exc}"
                outcome.exit_code = None
                return outcome

            try:
                proc.communicate(input=stdin_data, timeout=limits.wall_timeout_s)
            except subprocess.TimeoutExpired:
                outcome.timed_out = True
                _kill_group(proc)
                try:
                    proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
            finally:
                outcome.duration_s = round(time.monotonic() - start, 4)

        rc = proc.returncode
        if rc is not None and rc < 0:
            sig = -rc
            outcome.signal = sig
            outcome.signal_name = _signal_name(sig)
            outcome.crashed = sig in {int(s) for s in _FAULT_SIGNALS} and not outcome.timed_out
        else:
            outcome.exit_code = rc

        outcome.stdout, outcome.stdout_truncated = _read_capped(out_path, limits.output_cap)
        outcome.stderr, outcome.stderr_truncated = _read_capped(err_path, limits.output_cap)
    finally:
        if tmp_cwd_ctx is not None:
            tmp_cwd_ctx.cleanup()

    return outcome
