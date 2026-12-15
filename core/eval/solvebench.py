"""Solve benchmark: the REAL end-to-end solve rate, per archetype.

This is a different measurement from the classification eval in :mod:`core.eval.harness`.
That harness asks "did the classifier name the right archetype?"; this one asks the only
question that matters under CTF time pressure — **did the tool actually capture the
flag?** (CLAUDE.md principle 4: a solve is only a solve when we observed it.)

How it stays honest:

* Every binary is compiled fresh from a template with *randomised* knobs — buffer sizes,
  the saved-RIP / gate distance, the magic gate value, the win-function name, the input
  reader, and the protection flags — so no two runs are identical and the tool cannot be
  tuned to a fixed fixture (anti-overfitting).
* Every binary carries a **unique sentinel flag**. A case counts as SOLVED only when
  ``run_solve`` returns ``outcome == SOLVED`` *and* the captured flag equals that exact
  sentinel. A popped shell with the wrong flag, a scaffold, or a near-miss does not count.
* The sentinel is delivered three ways at once (a ``flag.txt`` in the firing dir, the
  ``FLAG`` env var, and the ``cat flag.txt`` flag command), so whichever primitive the
  winning path uses — shell, file printer, or ``getenv`` gate — the *same* sentinel is
  what must come back.
* Each solve runs in a child process under a hard wall-clock timeout, so a hung or
  pathological target is recorded as a timed-out miss instead of wedging the benchmark.

The result is a per-archetype and overall solve rate plus a list of every miss with its
honest one-line blocker.
"""

from __future__ import annotations

import multiprocessing as mp
import random
import secrets
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

# The six archetypes the solver actually attempts end to end.
SOLVE_ARCHETYPES = (
    "ret2win",
    "ret2libc",
    "format_string",
    "var_overwrite",
    "rop",
    "control_redirect",
)


@dataclass(frozen=True)
class SolveChallenge:
    """One generated, flag-bearing binary with a known exploitation shape.

    ``sentinel`` is the unique flag that must be captured for a solve to count.
    ``expected_solvable`` is our prior that the current solver *should* crack this variant
    in this environment; the benchmark then verifies that prior empirically. Variants we
    know are genuinely hard for the tool (PIE partial-overwrite, libc-dependent) are marked
    ``False`` so they are not mistaken for regressions when they miss — but they still run
    and still count in the real solve rate.
    """

    name: str
    archetype: str
    source: str
    flags: tuple[str, ...]
    sentinel: str
    expected_solvable: bool = True


# --- randomised building blocks -----------------------------------------------

# Win-function names the recon win-detector (core.recon.tables.WIN_RE) actually recognises,
# so every generated win IS flagged as a candidate — a name it misses would make the whole
# exploit targetless for a reason unrelated to the solver's logic.
_WIN_NAMES = (
    "win", "backdoor", "get_shell", "give_flag", "pwnme", "secret", "print_flag", "magic_gate",
)
_SETUP = "setvbuf(stdout,0,2,0); setvbuf(stderr,0,2,0);"


def _sentinel(rng: random.Random, archetype: str) -> str:
    """A unique, flag-shaped, obviously-synthetic sentinel for one binary.

    Matches the solver's flag regex (``[A-Za-z0-9_]{1,24}\\{...\\}``) and is unique per
    binary via a random token — so a captured flag can be matched exactly."""
    token = "".join(rng.choice("0123456789abcdef") for _ in range(12))
    return f"flag{{bx_{archetype}_{token}}}"


def _magic32(rng: random.Random) -> int:
    """A 4-byte gate value whose little-endian bytes are all printable non-whitespace.

    A ``scanf("%s")`` / line reader stops at whitespace and drops NULs, so a gate value
    the solver must *deliver through that reader* has to avoid 0x00 and any whitespace
    byte. Restricting every byte to 0x21..0x7e guarantees it survives, keeping the gate
    genuinely reachable rather than accidentally unsolvable for a reason unrelated to the
    tool's logic."""
    b = [rng.randint(0x21, 0x7E) for _ in range(4)]
    return b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24)


def _overflow_reader(rng: random.Random, buf: int, size: int = 400) -> tuple[str, str]:
    """Pick an input reader that can overflow ``buf`` bytes. Returns (includes, stmt)."""
    choice = rng.choice(("read", "scanf", "fgets"))
    if choice == "read":
        return "#include <unistd.h>", f"read(0, buf, {size});"
    if choice == "scanf":
        return "#include <stdio.h>", 'scanf("%s", buf);'
    return "#include <stdio.h>", f"fgets(buf, {size}, stdin);"


_ROP_GADGETS = (
    '__asm__(".intel_syntax noprefix\\n.globl _g\\n_g:\\n'
    "pop rdi\\n ret\\n pop rsi\\n ret\\n pop rdx\\n ret\\n pop rax\\n ret\\n syscall\\n ret\\n"
    '.att_syntax prefix\\n");'
)
_POP_RDI = (
    '__asm__(".intel_syntax noprefix\\n.globl _pr\\n_pr:\\n'
    'pop rdi\\n ret\\n.att_syntax prefix\\n");'
)

_NOPIE = ("-fno-stack-protector", "-no-pie", "-w")
_NOPIE_LAZY = ("-fno-stack-protector", "-no-pie", "-Wl,-z,relro,-z,lazy", "-w")
_NOPIE_EXECSTACK = ("-fno-stack-protector", "-no-pie", "-z", "execstack", "-w")
_PIE = ("-fno-stack-protector", "-fPIE", "-pie", "-w")


# A win routine that reveals the sentinel. A one-shot `cat flag.txt` printer is the
# reliable capture path (the committed solve test uses it): the flag lands in the first
# recv. A `system("/bin/sh")` win also pops a shell, but then depends on the flag command
# running cleanly in that shell's cwd — that occasionally yields a proven shell with no
# flag line, which (rightly) does not count as a sentinel capture. So every generated win
# prints the flag directly, including the format-string loop: re-firing the printer on the
# loop's remaining iterations just prints the flag again (harmless — the scorer scans for
# it), whereas racing a shell through those reads was the format-string benchmark's flake.
_WIN_PRINT_FLAG = 'system("/bin/cat flag.txt");'


# --- per-archetype generators --------------------------------------------------


def _gen_ret2win(rng: random.Random) -> list[SolveChallenge]:
    out = []
    # Four no-PIE variants (the reliably-solvable primary path) + one PIE partial-overwrite
    # variant (genuinely harder — marked not-expected, but still measured).
    plans = [
        (_NOPIE, True, "nopie"),
        (_NOPIE, True, "nopie"),
        (_NOPIE_EXECSTACK, True, "nx_off"),
        (_PIE, False, "pie"),
    ]
    for i, (flags, solvable, tag) in enumerate(plans):
        wname = rng.choice(_WIN_NAMES)
        buf = rng.choice((56, 64, 72, 80, 96, 120))
        inc, rd = _overflow_reader(rng, buf)
        src = (
            f"{inc}\n#include <stdio.h>\n#include <stdlib.h>\n"
            f"void {wname}(void){{ {_WIN_PRINT_FLAG} }}\n"
            f"void echo_input(void){{ char buf[{buf}]; {rd} puts(buf); }}\n"
            f"int main(void){{ {_SETUP} echo_input(); return 0; }}\n"
        )
        out.append(
            SolveChallenge(
                f"ret2win_{tag}_{i}", "ret2win", src, flags,
                _sentinel(rng, "ret2win"), expected_solvable=solvable,
            )
        )
    return out


def _gen_ret2libc(rng: random.Random) -> list[SolveChallenge]:
    out = []
    # Textbook leak-puts -> resolve libc -> ret2system. Needs a pop rdi gadget and a puts
    # leak primitive; no-PIE, lazy binding. Solvable only when the local libc resolves —
    # honest about that, so it is not a guaranteed-solve (expected_solvable True but the
    # report will show a libc-resolution miss if the host libc cannot be matched).
    for i in range(4):
        buf = rng.choice((56, 64, 72, 88, 104))
        rsize = buf + 336
        greet = rng.choice(("start", "go", "ready", "pwn"))
        # A multi-stage ret2libc chain carries libc addresses that can contain whitespace
        # or newline bytes, which a %s/fgets reader would truncate — so the chain primitive
        # requires a raw byte reader (read). Using a line reader here would make the binary
        # unsolvable for a reason unrelated to the solver's logic, not a fair measurement.
        src = (
            f"#include <unistd.h>\n#include <stdio.h>\n"
            f"{_POP_RDI}\n"
            f"void echo_input(void){{ char buf[{buf}]; read(0, buf, {rsize}); puts(buf); }}\n"
            f'int main(void){{ {_SETUP} puts("{greet}"); echo_input(); return 0; }}\n'
        )
        out.append(
            SolveChallenge(
                f"ret2libc_{i}", "ret2libc", src, _NOPIE_LAZY,
                _sentinel(rng, "ret2libc"),
            )
        )
    return out


def _gen_format_string(rng: random.Random) -> list[SolveChallenge]:
    out = []
    # printf(user) in a loop with a writable (partial-RELRO) GOT and a win() -> GOT
    # overwrite redirects printf into win(). No-PIE.
    for i in range(4):
        wname = rng.choice(_WIN_NAMES)
        buf = rng.choice((96, 112, 128, 160))
        # The GOT overwrite needs two printf calls: one to perform the %n write, one
        # ("trigger") to land in win(). Three-plus iterations give that headroom; the
        # classic "printf in a loop" shape. The win PRINTS the flag (like the ret2win
        # variants) rather than popping a shell: the redirect is identical either way, but a
        # printed flag lands directly in the tube — unbuffered stdout makes the sentinel the
        # tool's first recv, with no shell to drive. (A shell win is still exercised by the
        # solver's own shell-capture path; here we want the measurement to turn on the
        # overwrite working, not on racing a shell through the loop's remaining reads.)
        reads = rng.choice((3, 4, 5))
        rsize = buf - 8
        src = (
            "#include <stdio.h>\n#include <stdlib.h>\n#include <unistd.h>\n"
            f"void {wname}(void){{ {_WIN_PRINT_FLAG} }}\n"
            "int main(void){\n"
            f"    {_SETUP}\n    char buf[{buf}];\n"
            f"    for (int i = 0; i < {reads}; i++) {{\n"
            f"        int n = read(0, buf, {rsize});\n"
            "        if (n <= 0) break;\n        buf[n] = 0;\n        printf(buf);\n    }\n"
            "    return 0;\n}\n"
        )
        out.append(
            SolveChallenge(
                f"format_string_{i}", "format_string", src, _NOPIE_LAZY,
                _sentinel(rng, "format_string"),
            )
        )
    return out


def _gen_var_overwrite(rng: random.Random) -> list[SolveChallenge]:
    out = []
    # Overflow up to a gate local and stamp it with the magic value a cmp tests, unlocking
    # a flag path that prints getenv("FLAG"). No-PIE. The magic value and the gate distance
    # (via buffer size) are randomised per variant.
    for i in range(4):
        buf = rng.choice((56, 64, 72, 88, 100))
        magic = _magic32(rng)
        reader = rng.choice(("scanf", "fgets"))
        if reader == "scanf":
            inc, rd = "#include <stdio.h>", 'scanf("%s", buf);'
        else:
            inc, rd = "#include <stdio.h>", f"fgets(buf, {buf + 200}, stdin);"
        src = (
            f"{inc}\n#include <stdlib.h>\n"
            "void vuln(void){\n"
            "    unsigned int gate = 0;\n"
            f"    char buf[{buf}];\n    {rd}\n"
            f"    if (gate == {magic:#010x}u)\n"
            '        printf("flag: %s\\n", getenv("FLAG"));\n'
            '    else\n        puts("nope, not cool enough");\n}\n'
            f"int main(void){{ {_SETUP} vuln(); return 0; }}\n"
        )
        out.append(
            SolveChallenge(
                f"var_overwrite_{i}", "var_overwrite", src, _NOPIE,
                _sentinel(rng, "var_overwrite"),
            )
        )
    return out


def _gen_rop(rng: random.Random) -> list[SolveChallenge]:
    out = []
    # Plain ROP: a controlled gadget set (pop rdi/rsi/rdx/rax + syscall) + an overflow
    # reader, no win and no libc convenience — the solver must build an execve chain.
    for i in range(4):
        buf = rng.choice((72, 80, 96, 128))
        src = (
            f"#include <unistd.h>\n{_ROP_GADGETS}\n"
            f"void echo_input(void){{ char buf[{buf}]; read(0, buf, {buf + 320}); }}\n"
            "int main(void){ echo_input(); return 0; }\n"
        )
        out.append(
            SolveChallenge(
                f"rop_{i}", "rop", src, _NOPIE, _sentinel(rng, "rop"),
            )
        )
    return out


def _gen_control_redirect(rng: random.Random) -> list[SolveChallenge]:
    out = []
    # The "where do you want to jump?" shape: the program parses an address and calls it
    # through a function pointer. The exploit is to hand it a win function's address.
    for i in range(4):
        wname = rng.choice(_WIN_NAMES)
        src = (
            "#include <stdio.h>\n#include <stdlib.h>\n"
            f"void {wname}(void){{ {_WIN_PRINT_FLAG} }}\n"
            "void vuln(void){\n    void (*fp)(void) = 0;\n"
            '    scanf("%lx", (unsigned long *)&fp);\n    fp();\n}\n'
            f"int main(void){{ {_SETUP} vuln(); return 0; }}\n"
        )
        out.append(
            SolveChallenge(
                f"control_redirect_{i}", "control_redirect", src, _NOPIE,
                _sentinel(rng, "control_redirect"),
            )
        )
    return out


_GENERATORS = (
    _gen_ret2win,
    _gen_ret2libc,
    _gen_format_string,
    _gen_var_overwrite,
    _gen_rop,
    _gen_control_redirect,
)


def generate_solve_corpus(seed: int | None = None) -> list[SolveChallenge]:
    """Generate the full randomised solve corpus (several variants per archetype).

    ``seed`` makes a run reproducible; omit it for a fresh random corpus each time."""
    rng = random.Random(seed)
    corpus: list[SolveChallenge] = []
    for gen in _GENERATORS:
        corpus.extend(gen(rng))
    return corpus


def generate_variant(archetype: str, seed: int | None = None) -> SolveChallenge:
    """One freshly-generated, expected-solvable variant of ``archetype``.

    Used by the regression tests so they exercise a *generated* binary (which varies run
    to run) rather than a committed or hard-coded fixture — proving the solver generalises
    instead of overfitting one layout."""
    rng = random.Random(seed if seed is not None else secrets.randbits(64))
    gen = {g.__name__.removeprefix("_gen_"): g for g in _GENERATORS}[archetype]
    variants = [c for c in gen(rng) if c.expected_solvable]
    if not variants:
        raise ValueError(f"no expected-solvable variant for {archetype}")
    return rng.choice(variants)


# --- compiling + solving -------------------------------------------------------


def compile_solve_challenge(ch: SolveChallenge, out_dir: Path) -> Path | None:
    """Compile one challenge; return the binary path, or None on a build failure."""
    src = out_dir / f"{ch.name}.c"
    out = out_dir / ch.name
    src.write_text(ch.source)
    proc = subprocess.run(  # trusted gcc on our own generated source
        ["gcc", str(src), "-o", str(out), *ch.flags],
        capture_output=True,
        timeout=60,
        check=False,
    )
    return out if proc.returncode == 0 and out.exists() else None


@dataclass
class SolveOutcome:
    name: str
    archetype: str
    expected_solvable: bool
    sentinel: str
    solved: bool = False
    captured_flag: str | None = None
    outcome: str | None = None  # the ExploitResult outcome string (solved/unsolved/...)
    solver_archetype: str | None = None
    blocker: str | None = None
    elapsed_s: float = 0.0
    compiled: bool = True


@dataclass
class SolveBenchReport:
    seed: int | None
    outcomes: list[SolveOutcome] = field(default_factory=list)

    @property
    def total(self) -> int:
        return len(self.outcomes)

    @property
    def solved(self) -> int:
        return sum(1 for o in self.outcomes if o.solved)

    @property
    def solve_rate(self) -> float:
        return self.solved / self.total if self.total else 0.0

    def by_archetype(self) -> dict[str, tuple[int, int]]:
        """archetype -> (solved, total), in SOLVE_ARCHETYPES order."""
        agg: dict[str, tuple[int, int]] = {}
        for arch in SOLVE_ARCHETYPES:
            cases = [o for o in self.outcomes if o.archetype == arch]
            agg[arch] = (sum(1 for o in cases if o.solved), len(cases))
        return agg

    def misses(self) -> list[SolveOutcome]:
        return [o for o in self.outcomes if not o.solved]


def _solve_worker(path: str, cwd: str, sentinel: str, q) -> None:
    """Child-process worker: run the full solve pipeline and ship back a small result dict.

    Delivers the sentinel three ways (planted flag file, FLAG env, cat flag.txt flag
    command) so whatever primitive the winning path uses, the same sentinel must return.
    Runs in a child so the parent can enforce a hard wall-clock kill (principle 5)."""
    try:
        from core.exploit import AutopwnOptions, Target, run_solve

        Path(cwd, "flag.txt").write_text(sentinel + "\n")
        target = Target.local(path, cwd=cwd, env={"FLAG": sentinel})
        sr = run_solve(
            path, target, AutopwnOptions(flag_cmd="cat flag.txt", firing_cwd=cwd)
        )
        res = sr.result
        q.put(
            {
                "outcome": res.outcome if res else None,
                "flag": res.flag if res else None,
                "archetype": res.archetype if res else None,
                "blocker": (res.blocker or res.summary) if res else "no result",
            }
        )
    except Exception as exc:  # a crashed solve is a miss, not a benchmark crash
        q.put({"outcome": "error", "flag": None, "archetype": None, "blocker": str(exc)})


def _run_one(ch: SolveChallenge, binary: Path, timeout_s: float) -> SolveOutcome:
    out = SolveOutcome(
        name=ch.name,
        archetype=ch.archetype,
        expected_solvable=ch.expected_solvable,
        sentinel=ch.sentinel,
    )
    ctx = mp.get_context("fork")
    q = ctx.Queue()
    proc = ctx.Process(
        target=_solve_worker, args=(str(binary), str(binary.parent), ch.sentinel, q)
    )
    start = time.monotonic()
    proc.start()
    proc.join(timeout_s)
    out.elapsed_s = time.monotonic() - start

    if proc.is_alive():
        proc.terminate()
        proc.join(5)
        if proc.is_alive():
            proc.kill()
            proc.join()
        out.blocker = f"timed out after {timeout_s:.0f}s (hard wall-clock kill)"
        return out

    try:
        # Blocking get (not get_nowait): the child's queue feeder thread may still be
        # flushing the small result right after the process exits.
        data = q.get(timeout=5)
    except Exception:
        out.blocker = f"solve process exited without a result (exit {proc.exitcode})"
        return out

    out.outcome = data["outcome"]
    out.captured_flag = data["flag"]
    out.solver_archetype = data["archetype"]
    # The ONLY thing that counts as a solve: a verified SOLVED outcome whose captured flag
    # is exactly this binary's unique sentinel (principle 4 — no credit for a near-miss).
    out.solved = data["outcome"] == "solved" and data["flag"] == ch.sentinel
    if not out.solved:
        out.blocker = data.get("blocker") or "did not capture the sentinel"
    return out


def run_solve_bench(
    out_dir: Path,
    seed: int | None = None,
    timeout_s: float = 120.0,
    corpus: list[SolveChallenge] | None = None,
) -> SolveBenchReport:
    """Compile every generated binary into ``out_dir``, run the real solve pipeline on each
    under a hard per-case timeout, and count a solve only on a captured sentinel."""
    if shutil.which("gcc") is None:
        raise RuntimeError("gcc is required to build the solve corpus")
    corpus = corpus if corpus is not None else generate_solve_corpus(seed)
    out_dir.mkdir(parents=True, exist_ok=True)

    report = SolveBenchReport(seed=seed)
    for ch in corpus:
        binary = compile_solve_challenge(ch, out_dir)
        if binary is None:
            report.outcomes.append(
                SolveOutcome(
                    name=ch.name, archetype=ch.archetype,
                    expected_solvable=ch.expected_solvable, sentinel=ch.sentinel,
                    compiled=False, blocker="compile failed",
                )
            )
            continue
        report.outcomes.append(_run_one(ch, binary, timeout_s))
    return report


@dataclass
class RateStats:
    """Mean / lowest / highest of a set of per-run rates (the spread across seeds)."""

    mean: float
    lowest: float
    highest: float
    n: int

    @classmethod
    def of(cls, rates: list[float]) -> RateStats:
        if not rates:
            return cls(0.0, 0.0, 0.0, 0)
        return cls(sum(rates) / len(rates), min(rates), max(rates), len(rates))


@dataclass
class AggregateSolveReport:
    """The result of running the solve benchmark across several seeds and averaging.

    Every seed compiles the SAME shaped corpus (same archetypes, same count per archetype),
    so each run's per-archetype and overall denominators are identical — the mean of the
    per-run rates is therefore the honest average solve rate, and ``lowest`` / ``highest``
    show the seed-to-seed spread (how much the randomised layout moves the result)."""

    seeds: list[int] = field(default_factory=list)
    reports: list[SolveBenchReport] = field(default_factory=list)

    @property
    def runs(self) -> int:
        return len(self.reports)

    def overall_rates(self) -> list[float]:
        """Each run's overall solve rate, in seed order."""
        return [r.solve_rate for r in self.reports]

    def overall_stats(self) -> RateStats:
        return RateStats.of(self.overall_rates())

    def archetype_rates(self) -> dict[str, list[float]]:
        """archetype -> each run's solve rate for it, in seed order."""
        out: dict[str, list[float]] = {a: [] for a in SOLVE_ARCHETYPES}
        for r in self.reports:
            for arch, (solved, total) in r.by_archetype().items():
                out[arch].append(solved / total if total else 0.0)
        return out

    def archetype_stats(self) -> dict[str, RateStats]:
        return {a: RateStats.of(rates) for a, rates in self.archetype_rates().items()}


def run_aggregate_solve_bench(
    out_dir: Path,
    seeds: list[int],
    timeout_s: float = 120.0,
) -> AggregateSolveReport:
    """Run the solve benchmark once per seed and collect the reports for averaging.

    Each seed gets its own subdirectory under ``out_dir`` so the compiled corpora do not
    collide. Runs are sequential on purpose: the per-case timeout (principle 5) measures
    real solve time, and overlapping runs on a small host would inflate it into false
    timeouts, tainting the very rate we are trying to measure."""
    agg = AggregateSolveReport(seeds=list(seeds))
    for seed in seeds:
        seed_dir = out_dir / f"seed-{seed}"
        agg.reports.append(run_solve_bench(seed_dir, seed=seed, timeout_s=timeout_s))
    return agg


def format_aggregate_report(agg: AggregateSolveReport) -> str:
    """A plain-text averaged solve-rate report: mean + lowest/highest spread across seeds,
    per archetype and overall."""
    lines: list[str] = []
    seeds = ", ".join(str(s) for s in agg.seeds)
    lines.append(f"SOLVE BENCHMARK (aggregate) — {agg.runs} runs   (seeds: {seeds})")
    o = agg.overall_stats()
    lines.append(
        f"overall solve rate: mean {o.mean:.0%}   "
        f"(lowest {o.lowest:.0%}, highest {o.highest:.0%})"
    )
    lines.append("")
    lines.append(f"{'archetype':<18}{'mean':>8}{'lowest':>9}{'highest':>9}")
    lines.append("-" * 44)
    for arch, st in agg.archetype_stats().items():
        lines.append(
            f"{arch:<18}{st.mean:>7.0%}{st.lowest:>9.0%}{st.highest:>9.0%}"
        )
    lines.append("")
    lines.append(f"{'overall':<18}{o.mean:>7.0%}{o.lowest:>9.0%}{o.highest:>9.0%}")
    return "\n".join(lines)


def format_solve_report(report: SolveBenchReport) -> str:
    """A plain-text solve-rate report (per archetype + overall) with every miss listed."""
    lines: list[str] = []
    seed = "random" if report.seed is None else str(report.seed)
    lines.append(
        f"SOLVE BENCHMARK — end-to-end flag capture   (seed: {seed})"
    )
    lines.append(
        f"overall: {report.solved}/{report.total} solved  ({report.solve_rate:.0%})"
    )
    lines.append("")
    lines.append(f"{'archetype':<18}{'solved':>10}{'rate':>8}")
    lines.append("-" * 36)
    for arch, (solved, total) in report.by_archetype().items():
        rate = f"{solved / total:.0%}" if total else "-"
        lines.append(f"{arch:<18}{f'{solved}/{total}':>10}{rate:>8}")

    misses = report.misses()
    lines.append("")
    if not misses:
        lines.append("no misses — every generated binary was solved and its sentinel captured.")
    else:
        lines.append(f"misses ({len(misses)}):")
        for o in misses:
            tag = "" if o.expected_solvable else "  [known-hard]"
            lines.append(f"  - {o.name} ({o.archetype}){tag}: {o.blocker}")
    return "\n".join(lines)
