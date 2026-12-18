"""Thin wrapper around AFL++ — the fuzzing engine BinExplain conducts, never rebuilds.

Following CLAUDE.md principle 1 (stand on existing engines) this module owns exactly one
job: drive ``afl-fuzz`` as a subprocess and hand back raw facts (which mode ran, how many
execs, the crashing inputs it saved). It has NO opinion about exploitability or what to do
next — that is the fuzz conductor's job (``core/fuzz``). It mirrors the other engine
wrappers: every probe is cheap and cached, every run swallows its own failure and reports
it rather than raising.

AFL++ fuzzes a binary WITHOUT source in one of two coverage-capable binary-only modes plus
a blind fallback:

* **qemu** (``-Q``) — user-mode QEMU instruments any ELF at run time (``afl-qemu-trace``).
  The preferred source-less mode: real edge coverage, so the search is guided.
* **instrumented** — the target was already built with ``afl-cc``; afl auto-detects the
  embedded coverage map. (Our own test fixtures use this; real CTF targets rarely are.)
* **blackbox** (``-n``) — no coverage map at all, pure havoc mutation. Always available,
  but blind and slow; used only when no coverage mode is. Reported honestly as such.

A subtlety that bites: ``afl-fuzz`` installs its own signal handlers and IGNORES SIGTERM,
so a plain ``timeout`` cannot stop it. We launch it in its own session and SIGKILL the
whole process group at the budget — the same group-kill the sandbox uses.
"""

from __future__ import annotations

import functools
import os
import shutil
import signal
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

# core_pattern values starting with one of these mean a crash is piped to a handler
# (apport/systemd-coredump). The handler adds latency that makes AFL mis-time crashes as
# hangs, so by default AFL refuses to run. We cannot always fix the global knob (needs
# root), so we set AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES and note the reduced reliability.
_PIPE_CORE_PATTERN_PREFIXES = ("|",)


@dataclass(frozen=True)
class AflProbe:
    """What AFL++ machinery is present on this host — cheap, cached, no target run."""

    afl_fuzz: str | None  # path to afl-fuzz, or None
    afl_qemu_trace: str | None  # path to afl-qemu-trace (enables -Q source-less coverage)
    afl_cc: str | None  # path to afl-cc (compile-time instrumentation; test fixtures)
    afl_showmap: str | None  # path to afl-showmap
    core_pattern: str | None  # raw /proc/sys/kernel/core_pattern, or None if unreadable

    @property
    def available(self) -> bool:
        return self.afl_fuzz is not None

    @property
    def qemu_mode(self) -> bool:
        return self.afl_qemu_trace is not None

    @property
    def core_pattern_piped(self) -> bool:
        cp = self.core_pattern or ""
        return cp.startswith(_PIPE_CORE_PATTERN_PREFIXES)


def _read_core_pattern() -> str | None:
    try:
        with open("/proc/sys/kernel/core_pattern") as fh:
            return fh.read().strip()
    except OSError:
        return None


@functools.lru_cache(maxsize=1)
def probe_afl() -> AflProbe:
    """Cheap, cached capability probe for the AFL++ engine."""
    return AflProbe(
        afl_fuzz=shutil.which("afl-fuzz"),
        afl_qemu_trace=shutil.which("afl-qemu-trace"),
        afl_cc=shutil.which("afl-cc"),
        afl_showmap=shutil.which("afl-showmap"),
        core_pattern=_read_core_pattern(),
    )


@dataclass
class AflCrash:
    """One crashing input AFL saved — raw bytes plus the signal encoded in its filename."""

    data: bytes
    signal: int | None = None  # terminating signal number, parsed from the filename
    source: str = ""  # the crash filename (afl's own id:...,sig:... label)


@dataclass
class AflRun:
    """Facts about one campaign — never raises; a failure is carried in ``error``."""

    ran: bool = False
    mode: str = "none"  # qemu | instrumented | blackbox | none
    argv: list[str] = field(default_factory=list)
    budget_s: float = 0.0
    elapsed_s: float = 0.0
    execs: int | None = None  # execs_done from fuzzer_stats, if written
    crashes: list[AflCrash] = field(default_factory=list)
    seed_crashed: bool = False  # a seed itself crashed (afl aborts; still a discovery)
    error: str | None = None  # why the run could not start / produced nothing
    stderr_tail: str = ""


def _parse_sig(name: str) -> int | None:
    # afl crash files are named like "id:000000,sig:11,src:...,op:havoc,rep:..".
    for part in name.split(","):
        if part.startswith("sig:"):
            try:
                return int(part[4:])
            except ValueError:
                return None
    return None


def _collect_crashes(out_dir: Path, cap: int) -> list[AflCrash]:
    # AFL writes to <out>/default/crashes in modern (per-fuzzer dir) layouts and to
    # <out>/crashes in the legacy one; tolerate both.
    crashes: list[AflCrash] = []
    for crashes_dir in (out_dir / "default" / "crashes", out_dir / "crashes"):
        if not crashes_dir.is_dir():
            continue
        for entry in sorted(crashes_dir.iterdir()):
            if entry.name == "README.txt" or not entry.is_file():
                continue
            try:
                data = entry.read_bytes()
            except OSError:
                continue
            crashes.append(AflCrash(data=data, signal=_parse_sig(entry.name), source=entry.name))
            if len(crashes) >= cap:
                return crashes
    return crashes


def _read_execs(out_dir: Path) -> int | None:
    stats = out_dir / "default" / "fuzzer_stats"
    if not stats.is_file():
        stats = out_dir / "fuzzer_stats"
    try:
        for line in stats.read_text().splitlines():
            if line.startswith("execs_done"):
                return int(line.split(":", 1)[1].strip())
    except (OSError, ValueError):
        pass
    return None


def choose_mode(target: str, probe: AflProbe) -> str:
    """Pick the AFL mode for ``target``: instrumented > qemu > blackbox."""
    if _is_instrumented(target):
        return "instrumented"
    if probe.qemu_mode:
        return "qemu"
    return "blackbox"


def _is_instrumented(target: str) -> bool:
    """True if the ELF carries AFL compile-time instrumentation (an ``__afl_`` symbol).

    Cheap and dependency-free: scan the file for the marker strings afl-cc embeds. False
    for any ordinary (source-less) target, which is the common case.
    """
    try:
        with open(target, "rb") as fh:
            blob = fh.read(4 * 1024 * 1024)
    except OSError:
        return False
    return b"__afl_area_ptr" in blob or b"__AFL_SHM_ID" in blob


def _afl_env(probe: AflProbe, *, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    env["AFL_SKIP_CPUFREQ"] = "1"  # containers cannot write the cpufreq governor
    env["AFL_NO_UI"] = "1"  # we are not on a tty
    env["AFL_NO_AFFINITY"] = "1"  # do not fight other tasks for a core
    env.setdefault("AFL_MAP_SIZE", "65536")
    if probe.core_pattern_piped:
        # Crash detection is less reliable behind apport/systemd; proceed anyway and let
        # the conductor note it, rather than refuse to fuzz.
        env["AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES"] = "1"
    if probe.afl_qemu_trace:
        # Help afl locate its helpers when they live beside afl-qemu-trace rather than on
        # the default search path (our devcontainer symlinks them onto PATH, but be safe).
        env.setdefault("AFL_PATH", str(Path(probe.afl_qemu_trace).parent))
    if extra:
        env.update(extra)
    return env


def run_afl_campaign(
    target: str,
    *,
    seeds_dir: str,
    work_dir: str,
    budget_s: float,
    mode: str,
    target_args: list[str] | None = None,
    exec_timeout_ms: int = 2000,
    stop_on_first_crash: bool = False,
    crash_cap: int = 64,
) -> AflRun:
    """Run one time-budgeted AFL++ campaign and return the crashing inputs it found.

    ``mode`` is one of ``qemu`` | ``instrumented`` | ``blackbox`` (see module docstring).
    stdin is the default input channel; pass ``@@`` inside ``target_args`` for a target
    that reads a filename argument instead. The campaign is hard-bounded: ``-V budget_s``
    asks afl to self-exit, and we SIGKILL the process group at ``budget_s`` plus a margin
    as a backstop (afl ignores SIGTERM), so it can never outrun its budget.
    """
    probe = probe_afl()
    run = AflRun(mode=mode, budget_s=budget_s)
    if not probe.available:
        run.error = "afl-fuzz not on PATH (install AFL++: see .devcontainer/install-afl.sh)"
        return run

    out_dir = Path(work_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    argv: list[str] = [probe.afl_fuzz]
    if mode == "qemu":
        argv.append("-Q")
    elif mode == "blackbox":
        argv.append("-n")
    argv += [
        "-i", seeds_dir,
        "-o", str(out_dir),
        "-V", str(int(max(1, budget_s))),
        "-t", f"{exec_timeout_ms}+",  # '+' = skip too-slow inputs rather than call them hangs
        "-m", "none",  # no RLIMIT_AS cap (QEMU and modern libc need headroom)
        "--", os.path.abspath(target), *(target_args or []),
    ]
    run.argv = list(argv)

    extra = {"AFL_BENCH_UNTIL_CRASH": "1"} if stop_on_first_crash else {}
    env = _afl_env(probe, extra=extra)

    start = time.monotonic()
    err_path = out_dir / ".afl.stderr"
    try:
        with open(err_path, "wb") as err_fh:
            proc = subprocess.Popen(  # noqa: S603  fixed argv, no shell; target is boxed by afl
                argv,
                stdin=subprocess.DEVNULL,
                stdout=err_fh,
                stderr=subprocess.STDOUT,
                cwd=str(out_dir),
                env=env,
                start_new_session=True,  # own process group, so killpg reaches every child
            )
            # afl self-exits at -V; our own wall-clock SIGKILL is the backstop since afl
            # ignores SIGTERM. Give it a margin for startup/calibration and shutdown.
            hard_deadline = budget_s + 20.0
            try:
                proc.wait(timeout=hard_deadline)
            except subprocess.TimeoutExpired:
                _killpg(proc)
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
    except OSError as exc:
        run.error = f"failed to launch afl-fuzz: {exc}"
        return run
    finally:
        run.elapsed_s = round(time.monotonic() - start, 2)

    run.stderr_tail = _tail(err_path)
    # A seed that itself crashes makes afl abort before fuzzing — but that IS a discovery:
    # the conductor runs seeds through the sandbox first, so this is only a belt-and-braces
    # signal for the honest report.
    if "does not crash" in run.stderr_tail:
        run.seed_crashed = True

    run.ran = True
    run.execs = _read_execs(out_dir)
    run.crashes = _collect_crashes(out_dir, crash_cap)
    return run


def _killpg(proc: subprocess.Popen) -> None:
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        try:
            proc.kill()
        except ProcessLookupError:
            pass


def _tail(path: Path, n: int = 4096) -> str:
    try:
        data = path.read_bytes()
    except OSError:
        return ""
    return data[-n:].decode("utf-8", "replace")
