# Security & code-quality review — BinExplain CLI

**Scope:** hostile review of `core/` and `cli/` on branch `chore/code-review` (off `master`).
Emphasis on the paths that run or wrap untrusted binaries: every subprocess spawn, every
place a command/argv or path is built from untrusted input, temp-file handling, resource
bounding, and whether the sandbox actually isolates and bounds execution.

**Method:** `bandit -r core cli` and `semgrep --config=p/security-audit --config=p/python`
as starting leads, then a manual audit of the high-risk paths. `ruff` for the quality pass.

---

## Headline

The execution surface is, on the whole, built defensively and the design principles in
`CLAUDE.md` are honoured in the code:

- **No shell anywhere.** Zero `shell=True`, `os.system`, or `os.popen` in the tree. Every
  `subprocess.run/Popen` is invoked with a **list argv**, so the untrusted binary path and
  any arguments are passed as inert `argv` elements, never parsed by a shell. Command
  injection via a crafted path/filename is not possible on the paths reviewed.
- **Static engines never execute.** rizin/rz-bin/ghidra only *parse* the target; the path is
  always an argument and every call is timeout-bounded.
- **The one place the target runs** (`core/dynamic/sandbox.py`) boxes it in a fresh temp cwd,
  a new session (`setsid`) so a wall-clock timeout kills the whole group, bounded output
  files, and `setrlimit` caps.

Scanner results were thin, as expected for this codebase: **semgrep security-audit: 0
findings**; **bandit: only `B404`/`B603`** (the subprocess import + "subprocess without
shell=True" notices), each already carrying a `# noqa: S603` with a justification. These are
accepted — running the target *is* the point, and it is boxed. They are not real defects.

The two genuine findings below are **resource-exhaustion (DoS) gaps**, not injection/escape.
Both are in `core/` (shared with the web product, per `CLAUDE.md`), so they matter beyond the
CLI. Both are fixed on this branch.

---

## Findings

### M1 — Decompression bomb: unbounded inflate in `auto_decode` — **MEDIUM** — FIXED

**File:** `core/decode/decode.py` — `_try_gzip` / `_try_zlib` / `_try_bz2` / `_try_lzma`,
driven by `auto_decode()` (loops up to `_MAX_DEPTH = 8`).

**Problem.** The four decompressors called `gzip.decompress(data)` /
`zlib.decompress(data)` / `bz2.decompress(data)` / `lzma.decompress(data)` with **no bound on
output size**. The input is untrusted — a blob the operator pastes into `binexplain decode`,
or a string lifted verbatim from an attacker-authored binary by the encoded-string scanner —
and these formats amplify enormously: a few KB of zeros inflates to many GB (a classic
*decompression bomb*). A single such blob exhausts host memory and takes the tool (or the web
backend, where input arrives over HTTP with no `ARG_MAX` backstop) down with it. Worse,
`auto_decode` peels up to 8 layers, so a nested bomb amplifies repeatedly. This violates
`CLAUDE.md` principles 5 (speed discipline / no runaway work) and 6 (never crash/hang).

**Failure scenario.** `python -c "import gzip,sys; sys.stdout.buffer.write(gzip.compress(b'\0'*(2**31)))" > bomb`
then feeding `bomb` (a ~2 MB file) to the decode pipeline inflates to 2 GiB in one step.

**Fix.** Replaced the one-shot calls with incremental, **output-capped** decompression
(`_zlib_bounded` for gzip/zlib, `_obj_bounded` for bz2/lzma): each reads decoded output in
`max_length`-bounded chunks and returns `None` (decode simply doesn't fire that step) the
moment output would exceed `_MAX_DECOMPRESS = 64 MiB` — far above any real CTF artifact.
Correct round-trips are preserved; bombs are refused without inflating. Covered by
`tests/test_decode.py::test_decompression_bomb_is_refused_not_inflated` and
`::test_decompression_under_cap_still_decodes`.

### M2 — Sandbox did not bound process or fd creation (fork bomb) — **MEDIUM** — FIXED

**File:** `core/dynamic/sandbox.py` — `_make_preexec` / `SandboxLimits`.

**Problem.** The sandbox pre-exec hook set `RLIMIT_CPU`, `RLIMIT_AS`, `RLIMIT_FSIZE` and
`RLIMIT_CORE`, but **not `RLIMIT_NPROC`** (process/thread count) or `RLIMIT_NOFILE` (open
files). `RLIMIT_AS` is *per process*, so it does nothing against a target that forks. The
module docstring claimed "a runaway target cannot exhaust the host" — but a fork bomb
(`while(1) fork();`) could spawn processes unbounded during the 5 s wall-clock window,
exhausting the host's PID table / the user's task limit before the watchdog's `killpg` fires.
That is a real host-level DoS from an untrusted target, and it contradicts the module's own
stated guarantee.

**Failure scenario.** A CTF/test binary whose `main` is `for(;;) fork();`, run via
`binexplain dynamic`, `trace`, or the fuzz pre-pass — confirmed to balloon the UID's live
task count before my fix; bounded after it (`tests/test_dynamic_sandbox.py::test_fork_bomb_is_bounded_and_does_not_exhaust_host`).

**Fix.** Added `max_procs` (NPROC) and `max_open_files` (NOFILE) to `SandboxLimits` and apply
them in the pre-exec hook. Two subtleties the fix handles, both of which I hit while
verifying:

1. **`RLIMIT_NPROC` is per-user and counts *threads*, not just PIDs.** A flat ceiling, or a
   headroom sized by a PID undercount, would deny `fork()` with `EAGAIN` and brick a
   legitimate run on a busy host (violating principle 6). So the cap is sized in the *parent*
   as **current UID task count + headroom** (`_count_user_tasks` sums `/proc/<pid>/task`), and
   is simply skipped if the count can't be taken. `RLIMIT_NOFILE` is clamped to the existing
   hard limit.
2. **Trusted wrappers must be exempt.** gdb, and the strace/ltrace tracers, are the *direct*
   child and must themselves `fork()` to launch the target under ptrace — a tight NPROC
   denies them before they start. The fork/fd hardening (`harden_procs`) is therefore applied
   only when the untrusted binary is exec'd directly; `gdbrunner.py` and `behavior/runners.py`
   pass `harden_procs=False`. The target a wrapper runs is still bounded by CPU/AS/FSIZE + the
   wall-clock kill + `killpg`, which were already in place.

---

## Other things looked at and cleared (no action needed)

- **`flag_cmd`** (e.g. `cat flag.txt flag /flag.txt /flag 2>/dev/null`) is the operator's own
  command, sent via `io.sendline(...)` into the *exploited target's* popped shell, never to
  the host shell. In generated scripts it is emitted through Python `repr` (`{flag_cmd!r}`),
  so it can't break out of the string literal. Not a host-injection vector.
- **`one_gadget` / rizin / ghidra / afl** — all list argv, no shell, timeout- or
  wall-clock-bounded; paths are inert arguments.
- **Temp files** — all via `tempfile.TemporaryDirectory`/`mkdtemp` with a prefix and proper
  cleanup; no predictable `/tmp` names, no `mktemp` race. Fuzz crash files are named by a
  loop index (`crash0000.bin`), never from untrusted content — no path traversal.
- **`gdbrunner` `{STDIN}` substitution and rizin `cmd` strings** are built from our own
  analysis (addresses, our temp paths), not from target-controlled bytes.

## Code-quality / "AI-slop" pass

`ruff check core cli tests` is **clean** (no unused imports, no dead locals) and bandit found
no quality smells. Manual read-through turned up little:

- **FIXED (nit):** `sandbox._kill_group` iterated a pointless one-element tuple
  `for sig in (signal.SIGKILL,):` — flattened to a direct call with a clarifying comment.
- **Left as-is (noted):** the `flag_cmd` default string is duplicated between
  `AutopwnOptions` (`core/exploit/autopwn.py:54`) and `SolveContext` (`core/exploit/solvers/base.py:25`).
  Coupling them would introduce a cross-module import for a one-line constant with no behaviour
  attached; the duplication is harmless and the churn/risk isn't worth it. Flagging for
  awareness, not fixing.

---

## Verification

- `ruff check core cli tests` → **All checks passed.**
- `pytest` → **331 passed, 2 skipped** (328 pre-existing + 3 new regression tests; the lone
  `uefi_firmware` DeprecationWarning is third-party and pre-existing).
- Fix behaviour spot-checked live: decompression bombs for all four codecs are refused while
  normal and just-under-cap round-trips still decode; a compiled fork-bomb target stays
  bounded and is reaped, while gdb/strace/ltrace-backed paths (offset finder, win-probe,
  trace) still run.

**Net:** no injection or sandbox-escape defects found; the two resource-exhaustion gaps that
*were* present (decompression bomb, fork bomb) are closed, with the sandbox change scoped so
it bounds untrusted targets without bricking the trusted-wrapper paths.
