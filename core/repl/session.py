"""Interactive REPL session state + command dispatch (Feature 4).

The binary is loaded **once**; `recon`, `classify`, `explain`, `decode`, `identify` and
`solve` run against the cached state without reloading. All the logic lives here — pure,
TTY-free, and returning structured :class:`ReplResult`s — so the command dispatch and the
ghost-text suggestion engine are unit-testable without driving a terminal (the interactive
prompt_toolkit shell in ``cli/repl.py`` is a thin wrapper over this).

Ghost-text (:func:`suggest_next`) reads the session's findings and history to propose the
likely next move — e.g. once recon ranks a format-string bug on top, it suggests ``solve``.
It is a suggestion, never an action: nothing runs until the user types it.
"""

from __future__ import annotations

import shlex
from dataclasses import dataclass, field

# Archetypes the autopwn/solve path has a real shot at — used by the ghost-text engine.
_SOLVABLE = {"ret2win", "ret2libc", "rop", "ret2shellcode", "format_string", "canary_leak"}

_COMMANDS = ("recon", "classify", "explain", "decode", "identify", "solve", "help", "quit")


@dataclass
class ReplResult:
    """Structured outcome of one dispatched command (the shell renders ``lines``)."""

    command: str
    ok: bool = True
    lines: list[str] = field(default_factory=list)
    error: str | None = None
    exit: bool = False


@dataclass
class ReplSession:
    """Loaded-once state for one interactive session."""

    path: str
    fire: bool = True  # whether `solve` actually fires (False in tests / --script-only)
    report: object = None  # cached ReconReport
    classification: object = None  # cached ClassificationResult
    explain_report: object = None  # cached ExplainReport
    last_solve: object = None  # cached SolveReport
    history: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    # --- cached findings the ghost-text reads -----------------------------------

    @property
    def top_archetype(self) -> str | None:
        if self.classification and getattr(self.classification, "candidates", None):
            return self.classification.candidates[0].archetype
        return None

    @property
    def has_fmt_sink(self) -> bool:
        if self.explain_report is not None:
            if any(f.fmt_sinks for f in self.explain_report.functions):
                return True
        return self.top_archetype == "format_string"

    @property
    def has_win_target(self) -> bool:
        if self.report is not None and getattr(self.report, "win_candidates", None):
            return True
        if self.explain_report is not None:
            return any(f.is_win_target for f in self.explain_report.functions)
        return False

    # --- lazy analysis (loaded once, then cached) -------------------------------

    def _ensure_recon(self) -> None:
        if self.report is None:
            from core.archetypes import classify
            from core.exploit.autopwn import _RECON_OPTS
            from core.recon import run_recon

            self.report = run_recon(self.path, _RECON_OPTS)
            self.classification = classify(self.report)


def _fmt_recon(session: ReplSession) -> list[str]:
    r = session.report
    lines: list[str] = []
    if r.file:
        bits = r.file.bits or "?"
        link = r.file.linking or "?"
        pie = "PIE" if r.file.pie else "no-PIE"
        lines.append(f"{r.file.format or 'ELF'} {bits}-bit, {link}, {pie}")
    if r.protections:
        p = r.protections
        prot = [
            f"NX={'on' if p.nx else 'off'}",
            f"canary={'yes' if p.canary else 'no'}",
            f"RELRO={p.relro or '?'}",
        ]
        lines.append("protections: " + ", ".join(prot))
    if r.dangerous_imports:
        lines.append("risky imports: " + ", ".join(i.name for i in r.dangerous_imports[:10]))
    if r.win_candidates:
        lines.append("win candidate(s): " + ", ".join(s.name for s in r.win_candidates[:6]))
    if r.reader_call_sites:
        site = r.reader_call_sites[0]
        where = f"{site.func_name or '?'}" + (
            f" @ {site.call_vaddr:#x}" if site.call_vaddr else ""
        )
        lines.append(f"reads input via {site.reader}() in {where}")
    return lines or ["(no notable static facts)"]


def _fmt_classify(session: ReplSession) -> list[str]:
    c = session.classification
    if not c or not c.candidates:
        return ["(nothing classified)"]
    return ["ranked archetypes:"] + [
        f"  {i+1}. {cand.archetype} ({cand.confidence})" for i, cand in enumerate(c.candidates[:6])
    ]


def _fmt_explain(session: ReplSession) -> list[str]:
    rep = session.explain_report
    lines = list(rep.overview)
    for f in rep.functions[:8]:
        tag = " [win]" if f.is_win_target else ""
        lines.append(f"  {f.name}(){tag}: {f.headline}")
    for n in rep.notes:
        lines.append(f"note: {n}")
    return lines or ["(nothing to explain)"]


def dispatch(session: ReplSession, line: str) -> ReplResult:
    """Run one REPL command line against ``session``. Never raises."""
    line = line.strip()
    if not line:
        return ReplResult(command="", ok=True, lines=[])
    try:
        parts = shlex.split(line)
    except ValueError:
        parts = line.split()
    cmd, args = parts[0].lower(), parts[1:]

    if cmd in ("quit", "exit", "q"):
        return ReplResult(command="quit", exit=True, lines=["bye"])
    if cmd in ("help", "?", "h"):
        return ReplResult(
            command="help",
            lines=[
                "commands (the binary is loaded once; everything below reuses it):",
                "  recon           static facts + archetype ranking",
                "  classify        re-show the ranked archetypes",
                "  explain [--asm]  plain-language walkthrough of each function",
                "  decode <data>   auto-decode base64/hex/url/rot13/gzip/xor",
                "  identify <data> hash / file-type / encoding identification",
                "  solve [--script-only]   attempt a verified end-to-end exploit",
                "  help | quit",
            ],
        )

    try:
        return _run(session, cmd, args)
    except Exception as exc:  # a command failing must not kill the session
        return ReplResult(command=cmd, ok=False, error=f"{exc.__class__.__name__}: {exc}")
    finally:
        if cmd in _COMMANDS:
            session.history.append(cmd)


def _run(session: ReplSession, cmd: str, args: list[str]) -> ReplResult:
    if cmd == "recon":
        session._ensure_recon()
        return ReplResult(command=cmd, lines=_fmt_recon(session))

    if cmd == "classify":
        session._ensure_recon()
        return ReplResult(command=cmd, lines=_fmt_classify(session))

    if cmd == "explain":
        from core.explain import run_explain

        session.explain_report = run_explain(session.path, want_asm=("--asm" in args))
        return ReplResult(command=cmd, lines=_fmt_explain(session))

    if cmd == "decode":
        if not args:
            return ReplResult(command=cmd, ok=False, error="usage: decode <data>")
        from core.decode import auto_decode

        r = auto_decode(" ".join(args))
        chain = " -> ".join(s.codec for s in r.steps) or "(no standard layer)"
        lines = [f"layers: {chain}"]
        if r.final_text is not None:
            lines.append(f"decoded: {r.final_text}")
        elif r.xor_candidates:
            top = r.xor_candidates[0]
            lines.append(f"best XOR guess: key {top.key:#04x} -> {top.preview!r}")
        else:
            lines.append(f"bytes (hex): {r.final_hex[:96]}")
        return ReplResult(command=cmd, lines=lines)

    if cmd == "identify":
        if not args:
            return ReplResult(command=cmd, ok=False, error="usage: identify <data>")
        from core.decode import identify as run_identify

        r = run_identify(" ".join(args))
        lines = []
        if r.file_type:
            lines.append(f"file type: {r.file_type}")
        if r.hash_guesses:
            lines.append("hash: " + ", ".join(f"{g.name} ({g.confidence})" for g in r.hash_guesses))
        if r.encodings_present:
            lines.append("encodings: " + ", ".join(r.encodings_present))
        lines.extend(r.notes)
        return ReplResult(command=cmd, lines=lines or ["(nothing identified)"])

    if cmd == "solve":
        from core.exploit import AutopwnOptions, Target, run_solve

        script_only = "--script-only" in args or not session.fire
        sr = run_solve(
            session.path,
            Target.local(session.path),
            AutopwnOptions(fire=not script_only),
        )
        session.last_solve = sr
        res = sr.result
        lines = [f"top archetype: {res.archetype or '?'}", f"outcome: {res.outcome}"]
        if res.flag:
            lines.append(f"FLAG: {res.flag}")
        if res.blocker:
            lines.append(f"blocker: {res.blocker}")
        if res.summary:
            lines.append(res.summary)
        return ReplResult(command=cmd, lines=lines)

    return ReplResult(
        command=cmd,
        ok=False,
        error=f"unknown command {cmd!r} — type 'help' for the list",
    )


def suggest_next(session: ReplSession) -> tuple[str, str] | None:
    """Ghost-text: the likely next command + a one-line reason, or None.

    Pure function of session state — history plus what analysis has found so far.
    """
    hist = session.history
    if session.report is None:  # recon has not run yet (directly or via classify)
        return ("recon", "start with static recon")
    if session.has_fmt_sink and "solve" not in hist:
        return ("solve", "a format-string bug is on top — try an automated solve")
    arch = session.top_archetype
    if arch in _SOLVABLE and "solve" not in hist:
        return ("solve", f"recon ranks {arch} first — try an automated solve")
    if session.has_win_target and "solve" not in hist:
        return ("solve", "there is a win function — try a ret2win solve")
    if "explain" not in hist:
        return ("explain", "read a plain-language walkthrough of the code")
    if "solve" not in hist:
        return ("solve", "attempt an automated end-to-end solve")
    return None
