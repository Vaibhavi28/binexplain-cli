"""Campaign orchestration: the conductor that turns AFL output into a triaged report.

Flow (all bounded, never hangs, always returns something useful — principle 6):

1. Probe AFL and pick the mode for this target (qemu > instrumented > blackbox).
2. Prepare a seed corpus; sandbox-run each seed first. A seed that *already* crashes is a
   discovery in its own right — captured and triaged, then dropped from the corpus so AFL
   (which refuses an all-crashing corpus) still has something to mutate.
3. Run one time-budgeted AFL campaign. The process group is SIGKILLed at the budget.
4. Collect the crashing inputs, copy them somewhere durable, triage a capped number of
   them (each triage re-runs the input under gdb), and dedup by crash site.

The conductor owns the temp workspace and the durable crash directory; it leaves no stray
processes and honors the budget regardless of what the target does.
"""

from __future__ import annotations

import tempfile
import time
from pathlib import Path

from core.dynamic.sandbox import SandboxLimits, run_sandboxed
from core.engines.afl import AflCrash, choose_mode, probe_afl, run_afl_campaign

from .models import FuzzCapabilities, FuzzReport
from .seeds import drop_seed, load_seed_bytes, prepare_seeds
from .triage import dedup, triage_crash

# Triage re-runs each crash under gdb (~1-2s), so cap how many we inspect to keep the
# post-campaign phase bounded even when AFL saved hundreds of crashing inputs.
_TRIAGE_CAP = 24


def build_capabilities(target: str) -> FuzzCapabilities:
    """Probe, and resolve the mode / coverage / crash-detection facts for ``target``."""
    probe = probe_afl()
    caps = FuzzCapabilities()
    if not probe.available:
        caps.afl_present = False
        caps.afl_detail = "afl-fuzz not on PATH"
        caps.mode = "none"
        caps.mode_detail = "install AFL++ (see .devcontainer/install-afl.sh)"
        return caps

    caps.afl_present = True
    caps.afl_detail = f"afl-fuzz at {probe.afl_fuzz}"
    caps.qemu_mode = probe.qemu_mode
    caps.mode = choose_mode(target, probe)
    caps.coverage = caps.mode in ("qemu", "instrumented")
    caps.mode_detail = {
        "qemu": "QEMU mode (-Q): user-mode-QEMU edge coverage on a source-less binary",
        "instrumented": "target carries afl-cc instrumentation: native edge coverage",
        "blackbox": "black-box mode (-n): no coverage map — blind havoc, slower/weaker",
    }.get(caps.mode, caps.mode)

    if probe.core_pattern_piped:
        caps.crash_detection_reliable = False
        caps.crash_detection_detail = (
            f"core_pattern pipes to a handler ({(probe.core_pattern or '')[:40]}…): "
            "crashes may be missed/slow — set core_pattern to 'core' for best results"
        )
    else:
        caps.crash_detection_detail = "core_pattern is a file pattern (reliable)"
    return caps


def _sandbox_signal(path: str, data: bytes) -> int | None:
    """Run ``data`` through the sandbox once; return the fault signal, or None if clean."""
    try:
        outcome = run_sandboxed(
            [path], stdin_data=data, limits=SandboxLimits(wall_timeout_s=5.0), aslr_off=True
        )
    except Exception:
        return None
    if outcome.crashed and outcome.signal is not None:
        return outcome.signal
    return None


def run_campaign(
    path: str,
    *,
    budget_s: float,
    corpus_dir: str | None,
    target_args: list[str] | None,
    stop_on_first_crash: bool,
    durable_dir: str | None = None,
) -> FuzzReport:
    """Run the whole campaign and return a populated :class:`FuzzReport`."""
    path = str(Path(path).resolve())
    report = FuzzReport(path=path, budget_s=budget_s)
    report.capabilities = build_capabilities(path)

    if not report.capabilities.afl_present:
        report.blocker = "AFL++ not installed"
        report.next_step = (
            "install AFL++ (apt-get install afl++, or .devcontainer/install-afl.sh) "
            "then re-run — nothing was fuzzed"
        )
        return report

    start = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="binexplain-fuzz-") as work:
        seeds_dir = str(Path(work) / "in")
        out_dir = str(Path(work) / "out")
        prepare_seeds(seeds_dir, corpus_dir=corpus_dir)

        # Pre-fuzz pass: catch seeds that already crash (a free discovery) and remove them
        # so AFL has a valid, non-crashing corpus to start from.
        seed_crashes: list[AflCrash] = []
        for data in load_seed_bytes(seeds_dir):
            sig = _sandbox_signal(path, data)
            if sig is not None:
                seed_crashes.append(AflCrash(data=data, signal=sig, source="seed"))
                drop_seed(seeds_dir, data)
        if not load_seed_bytes(seeds_dir):
            # Every seed crashed: give AFL a trivially-safe seed so it can still mutate.
            (Path(seeds_dir) / "seed_safe").write_bytes(b"\n")

        afl = run_afl_campaign(
            path,
            seeds_dir=seeds_dir,
            work_dir=out_dir,
            budget_s=budget_s,
            mode=report.capabilities.mode,
            target_args=target_args,
            stop_on_first_crash=stop_on_first_crash,
        )
        report.ran = afl.ran or bool(seed_crashes)
        report.execs = afl.execs
        if afl.error:
            report.notes.append(afl.error)

        all_crashes = seed_crashes + list(afl.crashes)
        report.crashes_found = len(all_crashes)

        # Persist the raw crashing inputs somewhere durable before the temp dir is torn
        # down, so the report can point the operator at a file they can replay.
        durable = (
            Path(durable_dir)
            if durable_dir
            else Path(tempfile.mkdtemp(prefix="binexplain-crashes-"))
        )
        durable.mkdir(parents=True, exist_ok=True)

        triaged = []
        for i, ac in enumerate(all_crashes[:_TRIAGE_CAP]):
            crash_path = durable / f"crash{i:04d}.bin"
            try:
                crash_path.write_bytes(ac.data)
            except OSError:
                crash_path = None  # type: ignore[assignment]
            crash = triage_crash(path, ac.data, afl_signal=ac.signal)
            crash.input_path = str(crash_path) if crash_path else None
            triaged.append(crash)

        report.crashes = dedup(triaged)
        report.unique_crashes = len(report.crashes)

    report.elapsed_s = round(time.monotonic() - start, 2)
    _finish(report)
    return report


def _finish(report: FuzzReport) -> None:
    """Fill in the honest next-step / blocker line from what the campaign found."""
    caps = report.capabilities
    if not caps.coverage and report.unique_crashes == 0:
        report.notes.append(
            "ran in black-box mode (no coverage): the search is blind and weak — "
            "a coverage mode (QEMU) finds deeper bugs faster"
        )

    if report.unique_crashes == 0:
        report.blocker = f"no crash in the {report.budget_s:g}s budget"
        tips = []
        if not caps.coverage:
            tips.append("enable QEMU mode for coverage-guided search")
        if not caps.crash_detection_reliable:
            tips.append("set core_pattern to 'core' so crashes are not missed")
        tips.append("raise --budget, or supply a seed corpus closer to a valid input")
        report.next_step = "no crash found (not a failure) — " + "; ".join(tips)
        return

    best = report.best_crash
    if report.found_exploitable:
        report.next_step = (
            f"found {report.unique_crashes} unique crash(es); the top one gives RIP control "
            f"— run `solve` (or it auto-chains under `solve --fuzz`) to turn the "
            f"{best.input_len}-byte crasher into an exploit"
        )
    elif best and best.write_primitive:
        report.next_step = (
            f"found {report.unique_crashes} unique crash(es) including a possible write "
            "primitive — inspect the faulting instruction and consider a targeted overwrite"
        )
    else:
        report.next_step = (
            f"found {report.unique_crashes} unique crash(es), none with obvious control yet "
            "— triage the inputs; a longer budget or coverage mode may reach a control bug"
        )
