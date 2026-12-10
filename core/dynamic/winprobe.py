"""Win-function probing: which function, if we could reach it, hands us the win?

Static recon lists *every* defined function. This asks a dynamic question of each one:
if execution were redirected into it, **what does it print, and does it survive?** We

1. **enumerate** the real (defined, addressed) function entries, dropping C-runtime
   scaffolding and ``main`` itself;
2. **rank** them by leak-likelihood with a declarative, name-based heuristic (the
   ``flag``/``win``/``print_flag`` family scores highest) plus the ret2win prior;
3. **redirect** execution into the top-ranked ones under gdb (``call`` into the entry
   from a breakpoint at ``main``, so libc/stdio are initialised), with the inferior's
   stdout captured to a file;
4. record the captured stdout and a ``crashed?`` flag per function.

The *ranking* is a hypothesis; the captured output and crash flag are facts (CLAUDE.md
principle 3). A function whose captured output is flag-shaped is a near-certain win —
surfaced as ``prints_flag``.
"""

from __future__ import annotations

import os
import re
import tempfile

from core.recon.models import ReconReport
from core.recon.tables import WIN_RE

from .gdbrunner import gdb_available, run_gdb
from .models import WinProbe
from .sandbox import SandboxLimits

# C-runtime / toolchain scaffolding — real symbols, but jumping into them is pointless
# or harmful. Enumerated, never probed. ``main`` is excluded too (re-entry, not a leak).
_SKIP_RE = re.compile(
    r"^(_start$|_init$|_fini$|__libc_|__do_global|register_tm_clones$|deregister_tm_clones$|"
    r"frame_dummy$|__gmon_start__|__stack_chk|__cxa_|_dl_|call_weak_fn$|main$|"
    r"__libc_csu_(init|fini)$|abort$|exit$|_exit$)",
    re.IGNORECASE,
)

# Declarative leak-likelihood heuristic: (pattern, weight, reason). Weights add up.
_LEAK_PATTERNS: list[tuple[re.Pattern[str], float, str]] = [
    (re.compile(r"(get|read|print|cat|show|reveal|dump|give|leak).?flag", re.I), 5.0,
     "name reads as 'print the flag'"),
    (re.compile(r"(^|_)flag(_|$)|flag", re.I), 3.5, "name contains 'flag'"),
    (re.compile(r"(win|backdoor|magic|secret|bonus|gift|easter|reward)", re.I), 3.0,
     "classic win-function name"),
    (re.compile(r"(give|get|spawn|pop).?shell|shell$|^shell", re.I), 2.5,
     "name suggests spawning a shell"),
    (re.compile(r"(admin|debug|dev|god|cheat|unlock|override)", re.I), 2.0,
     "privileged/backdoor-sounding name"),
    (re.compile(r"(print|puts|dump|show|reveal|display|disclose|output|leak)", re.I), 1.5,
     "name suggests it writes output"),
    (re.compile(r"(system|exec|run.?cmd)", re.I), 1.5, "may run a command"),
]

# A flag shape in captured output — broad enough for flag{…}, CTF{…}, picoCTF{…}, etc.
_FLAG_OUT_RE = re.compile(r"[A-Za-z0-9_]{1,24}\{[^}\r\n]{1,256}\}")

_CAPTURE_CAP = 8 * 1024

# A plain C identifier gdb can resolve by name. Using the NAME (not a raw address) is
# what makes redirect probing correct under PIE: gdb relocates the symbol to its real
# runtime address, whereas a link-time vaddr (e.g. 0x11a9) is unmapped once the loader
# picks a base. A raw numeric target is only safe for non-PIE binaries.
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def score_function(name: str, *, is_win_candidate: bool) -> tuple[float, list[str]]:
    """Leak-likelihood score for one function name, with the reasons that fired."""
    score = 0.0
    reasons: list[str] = []
    for pattern, weight, reason in _LEAK_PATTERNS:
        if pattern.search(name):
            score += weight
            reasons.append(reason)
    if is_win_candidate:
        score += 2.0
        reasons.append("matched the ret2win name heuristic")
    return score, reasons


def enumerate_functions(report: ReconReport) -> list[WinProbe]:
    """Real function entries as ranked (unprobed) :class:`WinProbe` stubs, best first."""
    win_addrs = {s.vaddr for s in report.win_candidates if s.vaddr is not None}
    seen: set[int] = set()
    out: list[WinProbe] = []
    for sym in report.symbols:
        if sym.is_imported or sym.vaddr is None:
            continue
        if sym.type not in (None, "FUNC"):
            continue
        if sym.vaddr in seen or _SKIP_RE.search(sym.name):
            continue
        seen.add(sym.vaddr)
        score, reasons = score_function(sym.name, is_win_candidate=sym.vaddr in win_addrs)
        out.append(
            WinProbe(name=sym.name, vaddr=sym.vaddr, leak_score=score, leak_reasons=reasons)
        )
    # Rank: score desc, then by WIN_RE match (name prior), then address for stability.
    out.sort(key=lambda p: (-p.leak_score, 0 if WIN_RE.search(p.name) else 1, p.vaddr or 0))
    return out


def _parse_signal(out: str) -> str | None:
    m = re.search(r"Program received signal (\w+)", out)
    return m.group(1) if m else None


def _call_target(probe: WinProbe, *, is_pie: bool) -> str | None:
    """The gdb expression to redirect into, or None if we cannot do so safely.

    Prefer the symbol NAME (PIE-correct — gdb relocates it); fall back to the raw
    address only for non-PIE, where link-time == runtime.
    """
    if _IDENT_RE.match(probe.name):
        return probe.name
    if not is_pie and probe.vaddr is not None:
        return hex(probe.vaddr)
    return None


def _probe_one(
    path: str,
    probe: WinProbe,
    *,
    stdin_path: str,
    out_dir: str,
    timeout: float,
    limits: SandboxLimits,
    is_pie: bool,
) -> None:
    """Redirect execution into one function under gdb; fill ``probe`` in place."""
    target = _call_target(probe, is_pie=is_pie)
    if target is None:
        probe.note = "cannot redirect: PIE binary with a non-identifier symbol name"
        return
    out_path = os.path.join(out_dir, f"out_{probe.vaddr:x}.bin")
    open(out_path, "wb").close()
    commands = [
        "break main",
        f"run > {out_path} < {stdin_path}",
        'printf "BX_ANCHOR\\n"',
        f"call ((void(*)()) {target})()",
        # Flush the inferior's stdio so block-buffered output (no trailing flush, the
        # common case when stdout is a file not a tty) is captured, not lost. Best
        # effort: if the call crashed or fflush is unresolvable, gdb skips it and moves on.
        "call (int) fflush(0)",
        'printf "BX_POSTCALL\\n"',
    ]
    run = run_gdb(path, commands, timeout=timeout, disable_aslr=True, limits=limits)
    out = run.output

    if not run.ran:
        probe.note = run.detail or "gdb did not run"
        return
    if run.timed_out:
        probe.probed = True
        probe.note = "timed out (function may read input or loop)"
        probe.captured, probe.captured_truncated = _read_capture(out_path)
        return
    if "BX_ANCHOR" not in out:
        # Never reached main — can't anchor the redirect (stripped, or no main symbol).
        probe.note = "could not break at main to anchor the redirect"
        return

    probe.probed = True
    probe.signal_name = _parse_signal(out)
    # A crash *during the gdb-invoked call* is reported with these specific phrases;
    # BX_POSTCALL still prints afterwards, so it is not a crash signal by itself.
    probe.crashed = probe.signal_name is not None and (
        "called from GDB" in out or "will be abandoned" in out
    )
    probe.captured, probe.captured_truncated = _read_capture(out_path)
    probe.prints_flag = bool(_FLAG_OUT_RE.search(probe.captured))
    if not probe.crashed and ("exited" in out and "BX_POSTCALL" not in out):
        probe.note = "the called function terminated the process (exit)"


def _read_capture(out_path: str) -> tuple[str, bool]:
    try:
        with open(out_path, "rb") as fh:
            data = fh.read(_CAPTURE_CAP + 1)
    except OSError:
        return "", False
    truncated = len(data) > _CAPTURE_CAP
    return data[:_CAPTURE_CAP].decode("utf-8", "replace"), truncated


def probe_win_functions(
    path: str,
    report: ReconReport,
    *,
    max_probes: int = 10,
    stdin_data: bytes = b"",
    timeout: float = 8.0,
    limits: SandboxLimits | None = None,
) -> list[WinProbe]:
    """Enumerate, rank, and redirect-probe the top ``max_probes`` function entries.

    Returns the full ranked list; the top ``max_probes`` carry live probe results, the
    rest are enumerated-only (so the operator still sees the ranking). Requires gdb; with
    no gdb every entry comes back unprobed with a note.
    """
    limits = limits or SandboxLimits(wall_timeout_s=timeout)
    ranked = enumerate_functions(report)
    if not ranked:
        return ranked
    if not gdb_available():
        for p in ranked:
            p.note = "gdb unavailable — cannot redirect-probe"
        return ranked

    is_pie = bool(report.file.pie) if report.file else False
    with tempfile.TemporaryDirectory(prefix="binexplain-probe-") as tmp:
        stdin_path = os.path.join(tmp, "stdin.bin")
        with open(stdin_path, "wb") as fh:
            fh.write(stdin_data)
        for probe in ranked[:max_probes]:
            if probe.vaddr is None:
                continue
            _probe_one(
                path,
                probe,
                stdin_path=stdin_path,
                out_dir=tmp,
                timeout=timeout,
                limits=limits,
                is_pie=is_pie,
            )
    for probe in ranked[max_probes:]:
        probe.note = "not probed (outside top-ranked set)"
    return ranked
