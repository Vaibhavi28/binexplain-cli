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

# Every archetype the solver attempts end to end (ranked solvers + deterministic fallbacks).
SOLVE_ARCHETYPES = (
    "ret2win",
    "ret2libc",
    "format_string",
    "var_overwrite",
    "rop",
    "control_redirect",
    "srop",
    "stack_pivot",
    "ret2dlresolve",
)

# Difficulty axis, orthogonal to the archetype (CLAUDE.md / the AUTORUN task's twist levels):
#   clean         — textbook single-shot shape, default parameters;
#   parameterized — odd offsets, mixed protections, unusual input readers (the "heavily
#                   parameterized" level that the recogniser must stay robust under);
#   multistage    — more than one interaction/stage to reach or trigger the bug (a gate to
#                   pass first, a leak-then-exploit, a staging read before the overflow).
TWIST_LEVELS = ("clean", "parameterized", "multistage")


@dataclass(frozen=True)
class SolveChallenge:
    """One generated, flag-bearing binary with a known exploitation shape.

    ``sentinel`` is the unique flag that must be captured for a solve to count.
    ``expected_solvable`` is our prior that the current solver *should* crack this variant
    in this environment; the benchmark then verifies that prior empirically. Variants we
    know are genuinely hard for the tool (PIE partial-overwrite, libc-dependent, modern-glibc
    ret2dlresolve) are marked ``False`` so they are not mistaken for regressions when they
    miss — but they still run and still count in the real solve rate.

    ``twist`` places the variant on the difficulty axis (see ``TWIST_LEVELS``) so the report
    can break the solve rate down per archetype AND per twist level.
    """

    name: str
    archetype: str
    source: str
    flags: tuple[str, ...]
    sentinel: str
    expected_solvable: bool = True
    twist: str = "clean"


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

# A shell win (execve/system /bin/sh) — used by the register-starved classes (SROP, stack
# pivot, ret2dlresolve) whose whole point is to reach code execution, not a flag printer. The
# solver's shell-capture path runs `cat flag.txt` on the popped shell to grab the sentinel.
_POP_RDI_RSI_RDX_RAX_SYSCALL = (
    '__asm__(".section .text\\n.intel_syntax noprefix\\n.globl _gchain\\n_gchain:\\n'
    "pop rdi\\n ret\\n pop rsi\\n ret\\n pop rdx\\n ret\\n pop rax\\n ret\\n"
    'syscall\\n ret\\n pop rsp\\n ret\\n.att_syntax prefix\\n");'
)
_POP_RAX_SYSCALL = (
    '__asm__(".section .text\\n.intel_syntax noprefix\\n.globl _gsrop\\n_gsrop:\\n'
    'pop rax\\n ret\\n syscall\\n ret\\n.att_syntax prefix\\n");'
)
_POP_RDI_RSI_RDX = (
    '__asm__(".section .text\\n.intel_syntax noprefix\\n.globl _gdlr\\n_gdlr:\\n'
    'pop rdi\\n ret\\n pop rsi\\n ret\\n pop rdx\\n ret\\n.att_syntax prefix\\n");'
)


def _twist_for(i: int) -> str:
    """Tag the first generated variant of a class as the clean textbook shape and the rest as
    heavily-parameterized (randomised buffer/reader/protection)."""
    return "clean" if i == 0 else "parameterized"


# --- per-archetype generators --------------------------------------------------


def _gen_ret2win(rng: random.Random) -> list[SolveChallenge]:
    out = []
    # Four no-PIE variants (the reliably-solvable primary path) + one PIE partial-overwrite
    # variant (genuinely harder — marked not-expected, but still measured).
    # clean textbook, then a heavily-parameterized no-PIE pair (odd buffer, mixed reader,
    # NX-off), then the genuinely-hard PIE partial-overwrite (known-hard, still measured).
    plans = [
        (_NOPIE, True, "nopie", "clean"),
        (_NOPIE, True, "nopie", "parameterized"),
        (_NOPIE_EXECSTACK, True, "nx_off", "parameterized"),
        (_PIE, False, "pie", "parameterized"),
    ]
    for i, (flags, solvable, tag, twist) in enumerate(plans):
        wname = rng.choice(_WIN_NAMES)
        buf = 64 if twist == "clean" else rng.choice((56, 72, 80, 96, 120))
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
                _sentinel(rng, "ret2win"), expected_solvable=solvable, twist=twist,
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
                # leak puts@GOT -> resolve libc -> return a SECOND time into system: the whole
                # class is inherently multi-stage (a leak round-trip precedes the exploit).
                twist="multistage",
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
                _sentinel(rng, "format_string"), twist=_twist_for(i),
            )
        )

    # A single (NON-loop) printf followed by exit(): there is no second printf to re-call,
    # so the loop-only overwrite misses — the solver must redirect a GOT entry invoked AFTER
    # the format bug (exit@GOT). Exercises the multi-target broadening (multistage twist).
    wname = rng.choice(_WIN_NAMES)
    buf = rng.choice((96, 120, 128))
    src = (
        "#include <stdio.h>\n#include <stdlib.h>\n#include <unistd.h>\n"
        f"void {wname}(void){{ {_WIN_PRINT_FLAG} }}\n"
        "int main(void){\n"
        f"    {_SETUP}\n    char buf[{buf}];\n"
        f"    int n = read(0, buf, {buf - 8});\n    buf[n > 0 ? n : 0] = 0;\n"
        "    printf(buf);\n    exit(0);\n}\n"
    )
    out.append(
        SolveChallenge(
            "format_string_exit_4", "format_string", src, _NOPIE_LAZY,
            _sentinel(rng, "format_string"), twist="multistage",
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
                _sentinel(rng, "var_overwrite"), twist=_twist_for(i),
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
                twist=_twist_for(i),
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
                _sentinel(rng, "control_redirect"), twist=_twist_for(i),
            )
        )
    return out


def _gen_srop(rng: random.Random) -> list[SolveChallenge]:
    out = []
    # SROP: register-starved (pop rax + syscall, NO pop rdi/rsi/rdx) with a "/bin/sh" string.
    # One forged SigreturnFrame does execve. The clean/parameterized variants carry the
    # string (reliably solvable); the multistage variant removes it so the chain would have
    # to stage "/bin/sh" via a read frame (stack-address-dependent) — honest known-hard.
    plans = [
        (True, "clean", True),          # has /bin/sh, default buffer
        (True, "parameterized", True),  # has /bin/sh, odd buffer
        (True, "parameterized", True),
        (False, "multistage", False),   # no /bin/sh -> must stage it; known-hard
    ]
    for i, (has_binsh, twist, solvable) in enumerate(plans):
        buf = 64 if twist == "clean" else rng.choice((56, 72, 88, 96))
        rsize = buf + rng.choice((256, 320, 400))
        binsh_decl = 'char binsh[] = "/bin/sh";\n' if has_binsh else ""
        src = (
            f"#include <unistd.h>\n{binsh_decl}{_POP_RAX_SYSCALL}\n"
            f"void vuln(void){{ char buf[{buf}]; read(0, buf, {rsize}); }}\n"
            "int main(void){ vuln(); return 0; }\n"
        )
        out.append(
            SolveChallenge(
                f"srop_{twist}_{i}", "srop", src, _NOPIE,
                _sentinel(rng, "srop"), expected_solvable=solvable, twist=twist,
            )
        )
    return out


def _gen_stack_pivot(rng: random.Random) -> list[SolveChallenge]:
    out = []
    # Stack pivot: a SHORT overflow (room for the pivot gadget + target, not a full chain) plus a
    # global another read fills. Stage the execve chain in the global, overwrite the saved RIP
    # with `pop rsp ; ret` + the global's address. Inherently two-read (multistage), so the
    # clean variant is already a 2-stage shape; parameterized varies the sizes.
    plans = [("clean",) , ("parameterized",), ("parameterized",), ("multistage",)]
    for i, (twist,) in enumerate(plans):
        buf = 64 if twist == "clean" else rng.choice((56, 72, 88))
        stage_sz = rng.choice((1024, 1536, 2048))
        # Overflow just far enough to overwrite the saved RIP with a `pop rsp ; ret` gadget
        # AND the staging address right after it — but not far enough for a full inline chain.
        # gcc 16-byte-aligns the frame, so the saved RIP does NOT sit at `buf`: it sits past
        # roundup(buf,16) + 8 (saved rbp). Measuring the margin from `buf` while ignoring that
        # padding (e.g. buf+24 for a non-16-aligned buf) yields an overflow too short to even
        # express the pivot target — a malformed challenge, not a hard one. Clear the aligned
        # frame + saved rbp first, then leave room for the gadget (8) + staging address (8),
        # and vary the slack so the layout still differs run to run.
        pad = (-buf) % 16  # bytes gcc adds to 16-align the frame
        over = buf + pad + 8 + 16 + rng.choice((0, 8, 16))
        extra_read = ""
        if twist == "multistage":
            # an extra leading prompt read the pivot feed-order must account for: harder.
            extra_read = "    char tmp[16]; read(0, tmp, 8);\n"
        src = (
            f"#include <unistd.h>\nchar stage[{stage_sz}];\n{_POP_RDI_RSI_RDX_RAX_SYSCALL}\n"
            "void vuln(void){\n"
            f"{extra_read}"
            f"    char buf[{buf}];\n"
            f"    read(0, stage, {stage_sz});\n"
            f"    read(0, buf, {over});\n}}\n"
            "int main(void){ vuln(); return 0; }\n"
        )
        out.append(
            SolveChallenge(
                f"stack_pivot_{twist}_{i}", "stack_pivot", src, _NOPIE,
                _sentinel(rng, "stack_pivot"),
                expected_solvable=(twist != "multistage"), twist=twist,
            )
        )
    return out


def _gen_ret2dlresolve(rng: random.Random) -> list[SolveChallenge]:
    out = []
    # ret2dlresolve: non-PIE, partial RELRO (lazy binding), no leak, no system import — forge
    # the resolver structures to call system('/bin/sh'). The classic technique is HARDENED on
    # glibc >= ~2.35 (the resolver rejects the forged symbol index), so on a modern host these
    # are known-hard: the solver still builds + fires the complete chain and emits it as the
    # runnable human exploit path (principle 6), and reports an honest blocker, never a fake.
    for i in range(3):
        twist = ("clean", "parameterized", "parameterized")[i]
        buf = 64 if twist == "clean" else rng.choice((56, 72, 96))
        rsize = buf + rng.choice((256, 384, 512))
        src = (
            f"#include <unistd.h>\n{_POP_RDI_RSI_RDX}\n"
            f"void vuln(void){{ char buf[{buf}]; read(0, buf, {rsize}); }}\n"
            "int main(void){ vuln(); return 0; }\n"
        )
        out.append(
            SolveChallenge(
                f"ret2dlresolve_{twist}_{i}", "ret2dlresolve", src, _NOPIE_LAZY,
                _sentinel(rng, "ret2dlresolve"),
                # known-hard on modern glibc (see above) — still measured, still counts.
                expected_solvable=False, twist=twist,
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
    _gen_srop,
    _gen_stack_pivot,
    _gen_ret2dlresolve,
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
    twist: str = "clean"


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

    def by_twist(self) -> dict[str, tuple[int, int]]:
        """twist level -> (solved, total), in TWIST_LEVELS order."""
        agg: dict[str, tuple[int, int]] = {}
        for twist in TWIST_LEVELS:
            cases = [o for o in self.outcomes if o.twist == twist]
            agg[twist] = (sum(1 for o in cases if o.solved), len(cases))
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
        twist=ch.twist,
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
                    compiled=False, blocker="compile failed", twist=ch.twist,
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

    lines.append("")
    lines.append(f"{'twist level':<18}{'solved':>10}{'rate':>8}")
    lines.append("-" * 36)
    for twist, (solved, total) in report.by_twist().items():
        rate = f"{solved / total:.0%}" if total else "-"
        lines.append(f"{twist:<18}{f'{solved}/{total}':>10}{rate:>8}")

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
