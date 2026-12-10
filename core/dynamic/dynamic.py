"""Phase 3 orchestrator: run the target, watch it, and assemble a DynamicReport.

Single entry point, mirroring ``run_recon``. It is **total** — it never raises on a
well-formed call; a missing capability (no gdb, no angr) or a failed step degrades to a
note, and the report is always valid. This is explicitly OUT of the static hot path
(CLAUDE.md principle 5): the CLI exposes it as a separate ``dynamic`` command, never from
``analyze``.

Order of operations, cheapest first:

1. a plain **sandboxed baseline run** (facts: exit/signal/output);
2. if that faulted and gdb is present, a **crash trace** (where control died);
3. **win-function redirect probing** (opt-in-on-by-default; needs gdb);
4. the **symbolic leak-finder** (opt-in, off by default; needs angr; hard timeout).
"""

from __future__ import annotations

from dataclasses import dataclass

from core.recon.models import ReconReport

from .capabilities import probe_dynamic_capabilities
from .leakfinder import find_leak
from .models import DynamicReport
from .sandbox import SandboxLimits, run_sandboxed
from .trace import trace_crash
from .winprobe import enumerate_functions, probe_win_functions


@dataclass
class DynamicOptions:
    probe: bool = True  # win-function redirect probing (needs gdb)
    symbolic: bool = False  # angr leak-finder (opt-in, slow)
    max_probes: int = 10
    run_timeout_s: float = 5.0  # per sandboxed run / per redirect probe
    symbolic_timeout_s: float = 60.0  # hard wall-clock bound for the angr search
    aslr_off: bool = True
    stdin_data: bytes = b""


def _leak_targets(report: ReconReport, probes) -> list[tuple[int, str | None]]:
    """Pick addresses worth a symbolic reachability search, best first.

    The useful question is "can an *input* drive control flow into the thing that
    hands us the win?" — so we aim at the highest-value sinks only, not at every
    function that happens to run anyway:

    * if a redirect probe *proved* a function prints a flag, search only those — the
      answer "reachable with input X" or "not reachable, you must hijack" is maximally
      informative;
    * otherwise fall back to the ranked leak candidates (and static ret2win names).
    """
    targets: list[tuple[int, str | None]] = []
    seen: set[int] = set()

    def add(addr: int | None, name: str | None) -> None:
        if addr is not None and addr not in seen:
            seen.add(addr)
            targets.append((addr, name))

    confirmed = [p for p in probes if p.prints_flag and p.vaddr is not None]
    if confirmed:
        for p in confirmed:
            add(p.vaddr, p.name)
        return targets

    ranked = probes or enumerate_functions(report)
    for p in sorted(ranked, key=lambda x: -x.leak_score):
        if p.leak_score > 0:
            add(p.vaddr, p.name)
    for s in report.win_candidates:
        add(s.vaddr, s.name)
    return targets


def run_dynamic(
    path: str, report: ReconReport, opts: DynamicOptions | None = None
) -> DynamicReport:
    opts = opts or DynamicOptions()
    caps = probe_dynamic_capabilities()
    dr = DynamicReport(path=path, capabilities=caps)
    limits = SandboxLimits(wall_timeout_s=opts.run_timeout_s)

    # 1. baseline sandboxed run -------------------------------------------------
    dr.baseline = run_sandboxed(
        [path], stdin_data=opts.stdin_data, limits=limits, aslr_off=opts.aslr_off
    )
    dr.ran = True
    if dr.baseline.aslr_off is False and opts.aslr_off:
        dr.notes.append(caps.aslr_off_detail or "could not disable ASLR; addresses vary")

    # 2. crash trace, if the baseline faulted ----------------------------------
    if dr.baseline.crashed:
        if caps.gdb:
            dr.crash = trace_crash(
                path,
                stdin_data=opts.stdin_data,
                timeout=opts.run_timeout_s + 10,
                disable_aslr=opts.aslr_off,
                limits=limits,
            )
        else:
            dr.notes.append(f"baseline crashed but no gdb to trace it ({caps.gdb_detail})")

    # 3. win-function redirect probing -----------------------------------------
    probes = []
    if opts.probe:
        if caps.can_probe:
            probes = probe_win_functions(
                path,
                report,
                max_probes=opts.max_probes,
                stdin_data=opts.stdin_data,
                timeout=opts.run_timeout_s + 3,
                limits=limits,
            )
            dr.win_probes = probes
            if not probes:
                dr.notes.append("no defined function entries to probe")
        else:
            dr.win_probes = enumerate_functions(report)  # ranking only, unprobed
            reason = caps.gdb_detail if not caps.gdb else caps.ptrace_detail
            dr.notes.append(f"redirect probing needs gdb+ptrace — ranked only ({reason})")

    # 4. symbolic leak-finder (opt-in) -----------------------------------------
    if opts.symbolic:
        targets = _leak_targets(report, dr.win_probes)
        dr.leak = find_leak(path, targets, timeout_s=opts.symbolic_timeout_s)

    return dr
