# AUTORUN_NOTES — fuzzing-based bug discovery (branch `feat/fuzzing-discovery`)

Unattended run off `master`. Goal: make the tool FIND crashes in a binary, not just
classify known ones. Opt-in + time-budgeted (principle 5), honest, never hangs (principle
6). Tests + ruff clean. ONE PR, do NOT merge. Newest decisions first.

## Scope delivered

1. **AFL++ integration, source-less, coverage-guided.** New engine wrapper
   `core/engines/afl.py` drives `afl-fuzz` as a subprocess and returns raw facts (mode,
   execs, crashing inputs). Auto-picks the best mode per target:
   - **qemu** (`-Q`, `afl-qemu-trace`): user-mode-QEMU edge coverage on a **source-less**
     binary — the preferred path, built into the devcontainer.
   - **instrumented**: target already built with `afl-cc` (our test fixtures).
   - **blackbox** (`-n`): no coverage, blind havoc. Always available; reported honestly as
     blind/slower.
2. **New `binexplain fuzz ./target`** (`--budget` default 60s, `--seeds`, `--first`,
   `--keep`, `--json`) and **`solve --fuzz`** (`--fuzz-budget`). Both EXECUTE the target,
   both strictly opt-in and out of the hot path.
3. **Crash triage** (`core/fuzz/triage.py`): each crash re-run under the shared gdb
   crash-tracer; graded exploitability (likely / maybe / unlikely) with evidence, deduped
   by crash site, most-exploitable first. RIP control detected two ways — classic
   control-hijack (PC == fault addr) AND the common non-canonical smash (epilogue fault
   with a fully input-shaped saved `rbp`, the offset-finder's own signal).
4. **Chaining** (`core/exploit/solve.py`): a fuzz-discovered RIP-control crash is promoted
   into the ranked set so autopwn measures the offset and attempts a stack-smash solver —
   even on a binary the static classifier missed (`_promote_fuzz_discovery`). Verified
   end-to-end: `solve --fuzz` on a ret2win fixture discovers the crash AND captures the
   planted sentinel flag.
5. **Honest output** (principle 6): crashes found / which look exploitable / next step;
   "no crash in the Ns budget" is reported plainly as a fact, not a failure, with concrete
   next steps. Hard-bounded: `afl-fuzz -V budget` + a process-group SIGKILL backstop (afl
   ignores SIGTERM), so the budget is always honored.
6. **Devcontainer bake** (`.devcontainer/install-afl.sh`, wired into `post-create.sh`):
   installs the `afl++` apt package (black-box + instrumented) and BEST-EFFORT builds QEMU
   mode from source. Build failure degrades to black-box with an explicit printed blocker;
   it never fails the devcontainer build.
7. Tests: `tests/test_fuzz.py` (13) — seeds, triage grading (all tiers, via a monkeypatched
   tracer), dedup, the chain promotion, graceful no-AFL degradation, and a REAL budgeted
   campaign against a deliberately-crashable binary (coverage mode required, else skipped
   with a clear reason — black-box is too stochastic to assert on). STUDY.md updated.

## Environment / what the host actually supports (verified)

- **AFL++ 4.09c** installs from apt (`afl-fuzz`, `afl-cc`, `afl-showmap`). The apt package
  ships NO QEMU/FRIDA mode binaries.
- **QEMU mode built from source** and verified working on a NON-instrumented binary: crash
  found in ~1s with a live coverage map (`map size=16`). `afl-qemu-trace` installed to
  `/opt/afl/afl-qemu-trace` + symlinked to `/usr/local/bin` so it survives scratchpad
  cleanup; `install-afl.sh` reproduces this under `/opt/AFLplusplus`.
- gcc + gdb present; the triage tracer and offset-finder work unprivileged.

## Decisions / things that bit me (fixed)

- **Black-box `-n` is too stochastic to be a test oracle.** No coverage map (`map size=0`),
  ~1.7 ms/exec faux-forkserver: the same trivial overflow was found in 5.6s once and not at
  all in 60s another time. Decision: QEMU mode is the real deliverable; the integration test
  requires a coverage mode (qemu or afl-cc) and skips cleanly otherwise rather than flaking.
- **QEMU-mode build chain.** apt afl++ omits it; `build_qemu_support.sh` wants AFL's own
  tree (symlinked the apt binaries to satisfy its sanity check), a proper qemuafl submodule
  checkout (shallow clone broke it — use `git submodule update --init`), and `pkg_resources`
  for its bundled meson (gone from Python 3.14 → `pip install 'setuptools<81'`). All encoded
  in `install-afl.sh`.
- **afl-fuzz ignores SIGTERM**, so a plain `timeout` can't stop it — the campaign launches
  in its own session and SIGKILLs the process group at the budget (same as the sandbox).
- **AFL rejects a corpus where every seed crashes** ("need at least one valid input seed").
  Conductor sandbox-runs each seed first: a crashing seed is captured as a discovery and
  dropped from the corpus; if all crash, a trivially-safe seed is added so AFL still mutates.
- **Container `core_pattern` pipes to apport**, which mis-times crashes as hangs so AFL
  refuses to run. Set `AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1` and WARN (reduced
  reliability; `core_pattern=core` is best) — honesty over a silent gap. No root needed.
- **First-crash triage missed RIP control.** The first crash AFL saves is often a partial
  smash: faulting at the epilogue `ret` with a NULL si_addr but `rbp = 0x4141…`. The initial
  triage only checked PC == fault_addr and mis-graded it "unlikely". Added the saved-`rbp`
  input-shaped check (the offset-finder's proven signal) so the common non-canonical smash
  is correctly graded "likely / RIP control".
- **`solve` dynamic phase clobbered the fuzz notes** (`sr.dynamic_notes = list(dyn.notes)`);
  changed to `+=` so fuzz findings survive into the rendered output.

## Tests / checks
- `python -m pytest` → 276 passed (incl. 13 new fuzz tests). `ruff check core cli tests` →
  clean. Manual: `fuzz` + `fuzz --json` + `solve --fuzz` (ret2win) all verified by hand.
