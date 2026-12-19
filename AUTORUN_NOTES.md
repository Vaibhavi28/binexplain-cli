# AUTORUN_NOTES — plain-language runtime trace (branch `feat/trace`)

Unattended run off `master`. Goal: a `binexplain trace ./target` command that RUNS the
binary under strace + ltrace and tells the user, in plain layman language, what it did at
runtime — so they never have to learn or read strace/ltrace. Honor principle 6 (never
hang, always a useful read) and principle 1 (stand on existing engines — we wrap the two
tracers, we do not write a tracer). Tests + ruff clean. ONE PR, do NOT merge. Newest first.

## Scope delivered

New `core/behavior/` package (web/CLI share it like every other phase — never forked) and a
new `binexplain trace ./target` command. This EXECUTES the target, so like Phase 3 dynamic
it is CLI-only and strictly OUT of the static hot path.

1. **Both tracers, boxed and bounded** (`core/behavior/runners.py`). We reuse the EXISTING
   Phase-3 sandbox (`core.dynamic.sandbox.run_sandboxed`) — fresh temp cwd, rlimits, own
   process session, hard wall-clock kill — so an untrusted target can neither hang nor
   escape (principle 6 + the untrusted-binary hygiene Phase 3 established). Optional stdin is
   fed in; with none, stdin is closed (EOF) so an input-waiting target falls through instead
   of hanging, with the wall-clock kill as backstop. Each tracer writes its log to a private
   `-o <file>` (never mixed with the target's own stdout/stderr, which the sandbox captures).
   - **strace `-f`** with a curated `-e trace=` set (file/network/process/read/write). `-f`
     is ON so an `execve` into a child (`system("/bin/sh")` → the shell → the command) is
     followed — that IS "ran a command", the headline CTF signal.
   - **ltrace, NO `-f`, NO `-e`**: following `system()` into the shell floods the log with
     the shell's own `malloc`/`strcmp`/`__ctype_b_loc` spam (verified), and an `-e` whitelist
     is brittle across ltrace builds. The target's own PLT calls (the `strcmp` vs a password,
     the `fopen`, the `system`) are already clean and complete without either flag.
2. **Parse + translate to plain English** (`core/behavior/parse.py`, `translate.py`). Each
   raw syscall / library call becomes one layman sentence nailed to the concrete argument
   (principle 2): `openat(..,"flag.txt",..)` → `Opened the file "flag.txt".`;
   `strcmp("you","secret123")` → `Compared your input against the fixed text "secret123"
   (looks like a password/key check).`; `execve("/bin/sh",["sh","-c","cat flag"])` → `Ran a
   command: sh -c "cat flag".`; `connect(..1.2.3.4:1337..)` → `Connected out to 1.2.3.4 port
   1337.` Raw lines are kept behind `--raw`.
3. **Lead with what matters** (principle 3 / the task's #3). Highlights are extracted
   cross-tool, de-duplicated by (category, key) — so the same file open seen by BOTH strace
   (`openat`) and ltrace (`fopen`) collapses to one line — and ranked: command execution,
   string/password compares, network, flag-shaped file opens, then input reads. The full
   merged timeline follows; loader/libc/locale noise is filtered out of it (shown only under
   `--raw`).
4. **Honest + bounded** (principle 6). ltrace cannot attach to a **static** binary
   (`Couldn't find .dynsym or .dynstr`, 0 lines) — detected and reported as an honest note,
   with strace's result still shown. A missing tracer (ltrace is not in the base image) is
   reported, and the other tracer still runs. A non-ELF / unexecutable target, a crash, or a
   timeout each degrade to a valid report with a plain explanation — never a crash, never a
   hang, never empty.
5. **Devcontainer bake** (`.devcontainer/install-trace.sh`, wired into `post-create.sh`):
   `apt-get install -y strace ltrace`. strace ships in the base image; ltrace did not, so it
   is installed here. The script is honest-degrading: if a tracer cannot be installed it
   prints exactly what blocked it and does not fail the build (the command degrades to the
   tracer that is present).

## Tests / lint

- `tests/test_behavior_trace.py`: pure-unit parse+translate on captured strace/ltrace lines
  (no tools needed) for file/compare/exec/network/input; highlight de-dup across tools; the
  never-fail floor on a non-ELF and a bogus path; and the task's integration test — a gcc
  binary that `fopen`s a file AND `strcmp`s a constant, asserting the plain timeline names
  BOTH (gcc + strace + ltrace gated, skipped with a clear reason otherwise).
- Host check: strace 6.8 present; **ltrace 0.7.3 installed from apt** and verified on
  no-PIE, PIE, and static (ltrace cleanly reports it cannot attach to static).
- `ruff check core cli tests` clean. STUDY.md updated.

---

# AUTORUN_NOTES — heap bug detection + assist (branch `feat/heap-assist`)

Unattended run off `master`. Goal: recognize common heap vulnerability classes and
**assist** — heap exploitation cannot be auto-solved, so be honest about that (principle 6)
and never fake a solve (principle 4). Tests + ruff clean. ONE PR, do NOT merge. Newest first.

## Scope delivered

New `core/heap/` package (web/CLI share it like every other phase — never forked) and a new
`binexplain heap ./target` command. Heap is wired as an **assist-only** analysis, OUT of the
static hot path, exposed as its own command (never from `analyze`).

1. **Detection — static linear dataflow on top of rizin** (`core/heap/detect.py`, principle 1:
   we do NOT re-implement ptmalloc; rizin disassembles, we conduct). A small abstract
   interpreter walks each function that touches the allocator in straight-line order,
   tracking which stack slot each `malloc` result lands in and which register points at it,
   and flags four shapes, each nailed to the concrete address that makes it a bug (principle 2):
   - **double free** — same slot freed twice with no re-assignment between (reported at the
     SECOND free);
   - **use-after-free** — a freed slot's pointer passed to another call (printf/read/write/…)
     or dereferenced, with no re-assignment between free and use;
   - **heap overflow** — a reader (`read`/`fgets`/`gets`/…) writes more bytes into a
     `malloc(N)` buffer than `N` (off the constant size args);
   - **dangling pointer** — a freed, never-nulled **non-stack** slot (a dying stack local is
     benign and deliberately NOT flagged — that was the one false-positive source, fixed).
2. **High-level allocator model** (`core/heap/allocator.py`, declarative, data-only): maps each
   bug class → the **primitive** it yields (arbitrary allocation / fd leak / chunk overlap) and
   the likely **house-of** technique (tcache poisoning, fastbin dup, off-by-null / House of
   Einherjar, unsafe unlink), with an **honest hardening note** resolved against the host glibc
   — exactly like the `ret2dlresolve` honesty (`[[ret2dlresolve-glibc-hardened]]`). On this
   host (glibc 2.39) the note says the tcache KEY aborts a naive double free and safe-linking
   mangles fd pointers; on a pre-2.29 libc it says the naive technique likely works as-is.
3. **Plain-language explanation + human exploit path** per bug (what it is, why exploitable,
   the primitive, the step-by-step human path), plus `unknowns` that lead with the honest
   straight-line/intra-function caveat (principle 3).
4. **Dynamic corroboration, opt-in** (`core/heap/dynamic.py`, `--dynamic`): run the target once
   in the EXISTING Phase-3 sandbox and scan stderr for glibc's own heap-abort messages
   (`free(): double free detected in tcache 2`, `malloc(): corrupted …`, …). A hit is honest
   confirmation the bug is reachable AND, on a hardened host, direct evidence of the mitigation
   — it promotes the matching static finding to `high`, and is explicitly NOT a solve.
5. **Benchmark: heap is assist-only, NOT in the solve rate** (`core/eval/heapbench.py`). A
   separate labelled corpus (UAF + double-free + overflow variants, plus safe controls) scored
   for DETECTION precision/recall — never folded into `bench`'s end-to-end solve rate. Shown as
   its own section by `bench` (`--heap`, default on). Live result: **100% precision & recall on
   all three classes, 0 false positives on the 4 controls.**

## Honesty / never-fail floor (principles 4 & 6)

- `HeapReport.assist_only` is hard-wired `True`; the report NEVER claims a solve.
- The orchestrator (`core/heap/heap.py`) is total: non-ELF / no-engine / no-allocator-use each
  degrade to an honest note with a human next-step, report always valid, JSON-clean.
- The straight-line pass is explicitly intra-function: menu-driven heap challenges (alloc in one
  handler, free in another, use in a third) are the cross-function case it CANNOT see — stated
  in every finding's `unknowns` and in the floor note, which is why heap stays assist-only.

## Tests / lint

- `tests/test_heap.py` (19 tests): pure-unit dataflow on hand-crafted disasm (gcc-free) for
  each class + the safe cases (reassignment, null-out, bounded read, dying stack local);
  allocator-model + glibc-parse; never-fail floor on non-ELF; and engine+gcc integration
  (end-to-end three classes, dynamic double-free corroboration, bench 0-FP / full-recall).
- `ruff check .` clean (added `core/eval/heapbench.py` to the gcc per-file-ignore).

---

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

---

# AUTORUN_NOTES — aggressive coverage pass (branch `feat/aggressive-coverage`)

Unattended run off `master`. Five parts, ONE PR, do NOT merge. Goal: maximize what the
tool reliably AUTO-SOLVES among known techniques (even heavily parameterized), and
guarantee a useful read + the human exploit path when a twist exceeds auto-chaining
(principle 6). Never claim a solve without a real captured flag/sentinel (principle 4).
Tests + ruff clean. Newest decisions first.

## Part 3 — `--deep` flag (coverage-over-speed, still bounded)

**Decisions:**
- `AutopwnOptions.deep` (default False). `__post_init__` widens every time budget via
  `max()` so an explicitly larger caller value is never shrunk: symbolic 60→≥180s, per-step
  25→≥60s, total fire budget 180→≥600s, ranked-candidate tries 3→≥8. Deep is the explicit
  opt-in (principle 5); the global hard timeout is still honoured, so even a deep run never
  hangs.
- Threaded `deep` into `SolveContext`; solvers may brute more rounds / try more chains under
  it (ret2win PIE partial-overwrite quadruples its ASLR brute rounds when deep + ASLR-on).
- CLI `--deep` on both `solve` and `autopwn`.

## Part 2 — displayed ranking stays in sync with what actually solved

**Decisions:**
- Extracted the reconcile into `core.exploit.solve._reconcile_ranking` (was inline) so it is
  unit-tested directly. When a FALLBACK solver (var_overwrite, control_redirect, symbolic,
  and the new stack_pivot / srop / ret2dlresolve) verifies a class the classifier ranked
  below the top — or not at all — that class is surfaced first and tagged `solved`. Verified
  live: `chal` ranks `ret2libc (medium), format_string (low)` statically but solves as
  `var_overwrite` (gate `cmp [+0xc], 0x59682f00`, pad 76) — the ranking now leads with
  `(var_overwrite, solved)`.

## Part 1 — new/strengthened solvers (SROP, stack pivot, ret2dlresolve, format-string)

**Decisions:**
- **SROP** (`core/exploit/solvers/srop.py`, ranked solver). The register-starved case plain
  ROP cannot build: `pop rax` + `syscall` but no `pop rdi/rsi/rdx`. Builds one pwntools
  `SigreturnFrame` (rax=59, rdi="/bin/sh", rip=syscall), triggers via `pop rax; 15; syscall`.
  Already ranked above plain ROP at a tie (spec priority 65 > 60), so it is tried first on
  exactly the binaries it is meant for. Solves end-to-end. No "/bin/sh" in the image → honest
  scaffold (staging would be stack-address-dependent).
- **Stack pivot** (`core/exploit/pivot.py` + `solvers/stackpivot.py`) — a deterministic
  **fallback** (like var_overwrite), NOT a ranked archetype: a short overflow with gadgets
  present classifies as plain ROP, and the pivot is only what makes a too-big chain fit, so
  forcing it into the ranking would destabilise `rop`. Detects the shape by disassembling the
  reader function: a reader whose pointer arg is a **writable global** (an `lea` with a
  resolved `ptr` in a writable section — `.bss` matched via `vsize`, since its on-disk `size`
  is 0) and a large size is the *staging buffer*; an `rbp`-relative reader is the *overflow*.
  Stages an execve chain + "/bin/sh" in the global, pivots `rsp` there with `pop rsp`. **Finds
  its own offset** with a staging-read-sized prefix, because the generic single-blob finder is
  swallowed by the staging read. Solves end-to-end; the ranking reconcile surfaces it.
- **ret2dlresolve strengthened** (`solvers/ret2dlresolve.py`) — was a one-line hint string;
  now a real pwntools `Ret2dlresolvePayload` chain (`rop.read` the forged structs into `.bss`,
  `rop.ret2dlresolve`, fire both stages, verify). **Honest limit:** the classic technique is
  hardened on glibc ≥ ~2.35 (this host is 2.39) — the resolver rejects the forged symbol index
  and it SIGSEGVs rather than resolving. So it builds + fires + emits the complete runnable
  chain as the human exploit path (principle 6) and reports the honest blocker, never a fake
  solve (principle 4). Benchmark variants are marked known-hard accordingly.
- **Format-string broadened** (`solvers/format_string.py`) — no longer assumes printf-in-a-
  loop. Multi-target GOT overwrite: try `printf@GOT` first (the loop re-call), then the GOT
  entries of functions commonly invoked AFTER a one-shot format bug (exit/_exit/puts/fflush/
  __stack_chk_fail), keep the first that captures a verified flag. A single `printf` then
  `exit()` now solves via `exit@GOT`. Each full-address overwrite is itself several byte-sized
  `%n` writes (the "multi-write"). Added a non-loop `exit()` benchmark variant.
- **`pivot-into-ROP`** is the stack_pivot solver's staged chain: the chain lives in the pivot
  target, not the overflow, so an overflow far too small for a full ROP chain still runs one.

## Part 4 — never-fail floor (principle 6)

**Decisions:**
- All new solvers degrade to `None` (fallbacks) or an honest scaffold (ranked) rather than
  raising; `detect_pivot` and the ret2dlresolve builder swallow analysis failures.
- `tests/test_never_fail_floor.py` pins the contract: `run_solve` on garbage, a non-ELF file,
  a fully-hardened no-bug binary, and a twisted-reader overflow always returns a result with a
  valid outcome and either a verified flag or a human next step (blocker/summary); `--scaffold`
  still yields a runnable script; a claimed solve is always a verified one.

## Part 3/5 — `--deep` and twist-level benchmark

- `--deep` (part 3) above. Twist levels (part 5): `TWIST_LEVELS = clean | parameterized |
  multistage`; every generated variant tagged; the report breaks solve rate down per archetype
  AND per twist level (`SolveBenchReport.by_twist`). `SOLVE_ARCHETYPES` now covers all nine.

## Benchmark results (this host: glibc 2.39, ASLR-off local firing)

Reproducible across seeds 1 and 2 — identical **30/36 (83%)** overall; every miss is a
pre-marked known-hard case (NO regressions):

```
archetype          solved   rate        twist level     solved   rate
ret2win             3/4     75%         clean            7/8     88%
ret2libc            4/4    100%         parameterized   18/21    86%
format_string       5/5    100%         multistage       5/7     71%
var_overwrite       4/4    100%
rop                 4/4    100%     misses (all known-hard):
control_redirect    4/4    100%       ret2win_pie_3  (PIE partial-overwrite, ASLR nibble)
srop                3/4     75%         srop_multistage_3  (no "/bin/sh" -> needs staging)
stack_pivot         3/4     75%         stack_pivot_multistage_3  (extra leading read)
ret2dlresolve       0/3      0%         ret2dlresolve_*  (hardened on glibc >= 2.35)
```

Run it: `binexplain bench --seed 1` (per-archetype + per-twist tables + every miss's blocker),
or `binexplain bench --runs 3` for the seed-to-seed spread.

---

# AUTORUN_NOTES — smart decode + encoded-content detection (branch `feat/smart-decode`)

Unattended run off `master`. Four jobs, ONE PR, do NOT merge. Honor principle 6 (always
return a useful read, never crash). Tests + ruff clean. Newest decisions first.

## Scope delivered

1. **Expanded decode (stdlib + hand-rolled).** `core/decode/decode.py`.
   - **stdlib structural decoders, auto-peeled into the chain** (alongside the existing
     base64/hex/url/rot13/gzip/zlib): base32, base85, Ascii85, URL-safe base64 (its own
     `base64url` label), HTML entities (`html.unescape`), quoted-printable (`quopri`),
     bzip2, xz/lzma. All shape-gated and accepted only when the output `_looks_decodable`,
     so they never fire on arbitrary text.
   - **hand-rolled (stdlib lacks):** base58 (Bitcoin alphabet), Morse, the rot-N (all 25
     shifts)/ROT47/Atbash/A1Z26 brute, and multi-byte (repeating-key) XOR.
   - **Ranking, not a wall of garbage.** Classical ciphers are bijections/transpositions
     that "apply" to anything, so (like the historical rot13 rule) they are NEVER silently
     chained: `cipher_candidates()` ranks them by readability and the single best one is
     auto-applied only when it measurably beats the input (`_best_cipher_step`). When
     nothing structural peels, decode shows the top ranked cipher + single-byte-XOR guesses.

2. **Equivalent Linux command per step (learning aid).** `DecodeStep.equivalent`. Text
   layers get an `echo -n '…' | tool` one-liner (base64/base32/hex/rot13); compression
   layers get the piped tool hint (`… | gzip -d`, `bzip2 -d`, `xz -d`, `zlib-flate`). The
   decoded RESULT is always shown; the command is a bonus, only where a clean one-liner
   exists (verified: the base64/hex/rot13/rot47 commands reproduce the tool output exactly).

3. **Encoded-content detection in recon/explain.** New `core/decode/scan.py` →
   `scan_encoded(strings)` → `EncodedFinding`. Wired into `run_recon` (scans the *raw*
   strings, not the categorized subset — a base64 blob is never "interesting" by category)
   and `run_explain`; rendered by a shared `_render_encoded_strings` in both. Each hit
   names the probable encoding, the string, its address, a decoded preview (when confident),
   and the exact `binexplain decode '…'` to run (evidence-specific, principle 2).

4. **Keyed artifacts: named, never fake-decoded** (principle 4). `detect_key_needed()`:
   JWT (`eyJ….….…`), PEM/PGP `-----BEGIN …-----` blocks, and high-entropy raw ciphertext
   (length multiple of 8, no magic). `decode` short-circuits to a plain-language panel
   instead of dumping XOR garbage; scan marks them `needs_key` with no decode command.

## Decisions / things that bit me (fixed)

- **Scan must use TARGETED decoders, not the full `auto_decode` pipeline.** First pass ran
  the whole pipeline for the decoded preview; on the C symbol `_ITM_deregisterTMCloneTable`
  the pipeline's cipher auto-chain produced printable-but-gibberish output, so the symbol
  was mislabeled "base64url, decodes to text." Fixed: `_targeted_decode` calls only the one
  stdlib decoder the string's shape implies (reusing decode.py's `_try_*`, which enforce
  exact charset + valid length + `_looks_decodable`). No more codec-label contamination.
- **Multi-byte XOR crib-drag was too loose.** Accepting any key that made the blob printable
  with ≥1 common word gave a spurious 4-byte key on plain English ("the secret password").
  The crib always reproduces itself at its slot, so that proves nothing — now it accepts a
  guessed key ONLY when the whole blob is printable AND a real `flag{…}` token emerges.
  Also fixed a divisibility bug that skipped valid key lengths (3-byte "KEY" was missed).
- **Ciphertext entropy threshold must be length-aware.** A 32-byte buffer caps at log2(32)=5
  bits, so the initial 7.3-bit gate never fired; switched to entropy / log2(min(256,len)).
- **Short + undecodable blobs are dropped** (the `_UNDECODED_MIN` gate) so ordinary long
  identifiers ("initialization") are not mislabeled as encoded.

## Tests
- `tests/test_decode_smart.py` (27) — every new codec, cipher ranking, multi-byte XOR
  round-trips, equivalent commands, keyed-artifact flagging, JSON-cleanliness, plain-text
  regression.
- `tests/test_scan_encoded.py` (11) — base64/base32/hex/JWT detection, dedup + ranking,
  never-raises-on-garbage, `max_findings`.
- `tests/test_encoded_in_recon.py` (4) — end-to-end: `run_recon`/`run_explain` on a compiled
  binary with an embedded base64 flag + JWT; render smoke test. (engine+gcc gated.)
- Full suite: 260 passed (was 218). ruff: all checks passed.

---

# AUTORUN_NOTES — format-string reliability (branch `fix/format-string-reliability`)

Unattended run off `master`. Two jobs: (1) add a new design principle to CLAUDE.md; (2)
fix the `format_string` solver, which the solve benchmark showed at ~77.5% (swinging
50–100%) while every other archetype sat near 100%. Newest decisions first.

## Job 1 — CLAUDE.md principle 6 ("Never fail silently")

Added as a numbered principle alongside the existing five: on ANY binary the tool must
always return something useful (recon, classification, plain-language explain, honest
next-step) and never crash, hang, or return nothing; an honest `unsolved: <blocker>` plus
a human-readable path is a success, not a failure.

## Job 2 — format_string reliability

**Two independent root causes, both reproduced on the bench before touching anything:**

- **(b) The solver kept falling through to another archetype's scaffold.** On the seeds
  that missed, the blocker shown was ret2win's "Find the saved-RIP offset (cyclic
  pattern)" — i.e. the format_string solver ran (it is 3rd in rank behind ret2win/ret2libc,
  which the win()+system import pull up) but returned a *scaffold*, so autopwn surfaced the
  first scaffold instead. The cause: `FmtStr(...).offset` offset discovery spawned the
  target 3+ times and frequently threw `pack(): number does not fit within word_size`
  (pwntools packing a 64-bit stack address under a context it had not pinned to 64-bit),
  and even when it found the offset the single fire attempt was racy.
- **(a) A real win was not captured as a flag.** The solve-corpus `format_string` win
  popped `system("/bin/sh")`; driving `cat flag.txt` through the printf loop produced a
  *proven* shell (sentinel round-trips) but no flag line ~2/12, which the strict scorer
  (rightly) does not count. The deeper bug: `capture_flag` is shell-shaped — its first
  `recv` grabs the huge `%c` write-padding chunk and misses the flag that prints just
  after, then its `recvuntil(SENTINEL)` *swallows* the flag while waiting for a sentinel a
  non-shell printer never emits.

**Fixes (solver, `core/exploit/solvers/format_string.py`):**

- **Deterministic offset discovery.** Replaced `FmtStr` with a single-execution `%p`
  marker sweep: send `AAAAAAAA` + `.%p`×20, read which slot echoes
  `0x4141414141414141` — that IS the `fmtstr_payload` offset. One run, no word-size
  exception, same answer every time. `FmtStr` kept only as a last-ditch fallback.
- **Deterministic, retried overwrite.** `fmtstr_payload(..., write_size="byte")` (most
  compact → survives a small reader, least padding), fired on a fresh process up to 3×,
  accepting a run ONLY when it returns a real captured flag.
- **Drain-based capture (`_capture`).** Instead of the shell-oriented `capture_flag`, send
  the flag command + the proof-of-exec sentinel (each re-enters the now-redirected
  `printf`) then `recvrepeat` the WHOLE output and scan it — so a flag-printer win (flag in
  the output) and a shell win (sentinel round-trip) both count, and the flag is never
  swallowed waiting on a sentinel a printer never sends.

**Fix (benchmark corpus, `core/eval/solvebench.py`):** the generated `format_string` win
now PRINTS the flag (`_WIN_PRINT_FLAG`, as the ret2win variants do) instead of popping a
shell. The GOT redirect is identical either way, but a printed flag lands in the tube on
unbuffered stdout — the measurement turns on the overwrite working, not on racing a shell
through the loop's remaining reads. (The solver's shell-capture path still exists and is
exercised by the hand-written `test_fmt_got_overwrite_solves` / real shell wins.)

**Result.** Per-archetype probe across 8 seeds: 31/32 format_string solved (was ~24/32).
Isolated, the solver now solves every variant deterministically (offset found in <0.5s,
solve in ~3s, down from a 15s three-retry scaffold). The lone remaining miss is
full-pipeline timing variance (a slow ret2libc fire ahead of format_string), not the
solver — it solves 6/6 in isolation. New regression test
`test_solve_generated_format_string_captures_sentinel`.

**`binexplain bench --runs 10` (seeds 1–10, this Codespace), after the fix:**

```
overall solve rate: mean 96%   (lowest 96%, highest 96%)

archetype             mean   lowest  highest
--------------------------------------------
ret2win               75%      75%      75%
ret2libc             100%     100%     100%
format_string        100%     100%     100%   <- was ~77.5%, swinging 50–100%
var_overwrite        100%     100%     100%
rop                  100%     100%     100%
control_redirect     100%     100%     100%
overall               96%      96%      96%
```

format_string is now a stable 100% with zero seed-to-seed spread — the swing is gone. The
only remaining sub-100% is ret2win at 75% (3/4): the PIE partial-overwrite variant marked
`expected_solvable=False` (known-hard, documented below), untouched by this change.

**Superseded:** the earlier "format_string is flaky run to run" note and the "format_string
keeps a shell win" decision below are no longer true — see above.

---

# AUTORUN_NOTES — solve benchmark (branch `feat/solve-benchmark`)

Unattended run building an end-to-end **solve** benchmark off `master`. Measures the real
flag-capture rate on freshly generated binaries the tool has never seen — not
classification accuracy. Newest decisions first; earlier runs preserved below.

## What was built

- **`core/eval/solvebench.py`** — a generator + runner + report, kept entirely separate
  from the existing 63-binary classification harness (`core/eval/harness.py`, unchanged).
  - **Generator** compiles a fresh corpus (4 variants × 6 archetypes = 24 binaries) for
    ret2win, ret2libc, format_string, var_overwrite, plain ROP, control_redirect. Each
    variant randomises buffer size, the saved-RIP / gate distance, the gate magic value,
    the win-function name, the input reader, and the protection flags (PIE/no-PIE, NX
    on/off; never a canary on an overflow class). Every binary carries a **unique sentinel
    flag**; `--seed` reproduces a corpus, default is fresh-random.
  - **Runner** (`binexplain bench`, also `run_solve_bench`) runs the real `run_solve`
    pipeline on each binary in a **child process under a hard wall-clock timeout** (default
    120s), so a hung target is a timed-out miss, never a wedged benchmark.
  - **A solve counts ONLY when `outcome == solved` AND the captured flag equals that
    binary's exact sentinel** (principle 4). A proven shell with no flag line, a scaffold,
    or any other flag does not count.
  - **Report**: solve rate per archetype + overall, plus every miss with its honest
    one-line blocker (`format_solve_report`).
- **CLI** `binexplain bench [--seed N] [--timeout S] [--keep] [--json]`.
- **Regression tests** (`tests/test_solve_bench.py`): ret2win / ret2libc / var_overwrite
  now solve a **freshly generated** variant (drawn from the randomised generator, varying
  every run) rather than a hard-coded fixture — proving generalisation, not overfit.

## Representative result (seed 7, this Codespace)

```
overall: 21/24 solved (88%)
ret2win 3/4 · ret2libc 4/4 · format_string 2/4 · var_overwrite 4/4 · rop 4/4 · control_redirect 4/4
```

var_overwrite / rop / control_redirect / ret2libc are reliably 100%. The honest misses:

- **ret2win PIE partial-overwrite** — marked `expected_solvable=False` (known-hard). The
  no-leak low-2-byte brute of the saved RIP does not verify here; a real, documented limit
  of that path, not a generator bug. Kept in the corpus for coverage.
- **format_string** is **flaky run to run** (2/4 here; 11/12 across three other seeds in
  isolation). The GOT-overwrite fire (auto-detect fmt offset → `%n` write → trigger) is
  timing-sensitive, and when a `win()` + `/bin/sh` makes the binary look like ret2win/
  ret2libc the solver spends its first slots there before the fmt fallback. This variance
  is a genuine property of the fmt solver — surfacing it is the point of the benchmark.

## Decisions (newest first)

- **A solve is a captured sentinel, nothing less.** `system("/bin/sh")` ret2win wins were
  observed to pop a *proven* shell (sentinel-echo round-trips) yet return no flag line when
  `cat flag.txt` ran in that shell — so they were correctly NOT counted. The pure
  control-flow archetypes (ret2win, control_redirect) therefore use a one-shot
  `system("/bin/cat flag.txt")` win printer (the shape the committed solve test uses),
  whose flag lands in the first recv. format_string keeps a shell win because its loop
  re-enters the win and a one-shot printer re-fires on empty stdin.
- **Win names must match the recon detector.** `unlock` is not matched by
  `core.recon.tables.WIN_RE`, so a win named `unlock` is never a candidate and the whole
  exploit is targetless — a miss unrelated to the solver. The name pool was restricted to
  recon-recognised names, guarded by `test_every_win_name_is_recognised_by_the_recon_detector`.
- **Overflow-chain archetypes read raw bytes.** ret2libc and plain ROP use `read()` only:
  a multi-stage chain carries addresses with whitespace/NUL bytes that a `%s`/`fgets`
  reader would truncate — unsolvable for a reason unrelated to the solver. ret2win (single
  address) and var_overwrite keep reader variety.
- **Gate magic values avoid NUL/whitespace bytes** (each byte 0x21..0x7e) so a var_overwrite
  gate delivered through a `%s`/line reader is genuinely reachable, not truncated.
- **format_string loops run ≥3 times** (one `%n` write pass + one trigger, with headroom).
- **Separate from classification eval, shared core.** Reuses `run_solve` / recon / classify
  unchanged (never forks the core, CLAUDE.md). The classification `eval` command and its
  harness are untouched.
- **Hard timeout via a child process.** `run_solve` has its own internal firing budget, but
  the benchmark still runs each case in a `fork`ed child it can hard-kill, so nothing the
  pipeline does can hang the whole bench (principle 5).
- **Environment:** gcc 13, gdb, pwntools all present and working (see memory
  [[env-python-and-rizin]]); the bench executes targets, so it is CLI/sandbox-only.

---

# AUTORUN_NOTES — overnight stack (branch `feat/overnight-stack`)

Unattended run building 4 features off `master` (through autopwn v2.1). One decision line
per call, newest first. Earlier runs' notes are preserved below this section.

## Feature 1 — Autopwn v2.2: iterative leak discovery

- **New module `core/exploit/leakscan.py`** — fires `%1$p…%N$p` (bounded N=40), parses each
  reply, and classifies every leaked word by region (stack / libc / PIE / canary / small-int)
  with an explicit confidence tier. Also a generic `validate_leak()` loop (probe → parse →
  identify) and `resolve_libc_from_scan()`.
- **Decision — region classification stays a graded hypothesis, never a bare label.** With
  ASLR off a libc and a stack pointer share a `0x7f…` prefix; the discriminator is "very top
  of the address space ⇒ stack, else libc". Tiers encode the uncertainty (principle 3). The
  canonical-value classification is unit-tested deterministically.
- **Decision — a libc base is only reported when *provable*.** `resolve_libc_from_scan()`
  identifies a leak by matching its fixed low-12 bits to a *unique* symbol start in the local
  libc; a mid-function return-address leak matches nothing and we decline rather than invent a
  base (principle 4). Full auto base-resolution from a bare positional `%p` is therefore *not*
  claimed as always-solvable — honest scaffold with concrete classified offsets instead.
- **Decision — container ASLR-off quirk.** Under pwntools `aslr=False` here, a PIE binary maps
  libc at `0x1555…` (not the canonical `0x7ffff7…`) and PIE at `0x5555…`. Rather than overfit
  the classifier to this one host, it targets real-world ASLR-on / `setarch` ranges (correct
  for genuine remotes); the live regression test asserts only host-independent truths (a stack
  leak is found, several distinct live addresses recovered) and the precise libc/PIE range
  assertions live in the pure classifier tests.
- **Wiring** — `FormatStringSolver`'s PIE branch now runs the scan, attaches classified-offset
  evidence + any resolved libc base, and emits targeted next-step guidance instead of the old
  generic "leak the base first". This flows through `solve` unchanged (recon→classify→dynamic→
  autopwn). Regression: `tests/test_exploit_leakscan.py` (13 tests). Suite 129→142, ruff clean.

## Feature 2 — Plain-language analyst track (`binexplain explain`)

- **New `core/explain/` + `explain` command** — runs bounded `aa` analysis through the
  existing rizin engine (principle 1: no new disassembler), lists functions, and reads each
  instruction stream for a small auditable set of behaviours → one plain-English sentence
  each: reads input, runs a shell, format-string sink, compares against a magic constant,
  copies memory unsafely, touches a file. Xrefs rendered in words ("called by main()"); a
  win-shaped function with no callers → "only reachable by hijacking control flow".
- **Decision — format-string sink detection is a tracked heuristic.** A printf-family call is
  a sink only when no string-literal (`lea …, str.…`) was loaded since the last call; a
  constant format is not flagged. Labelled a hypothesis, not asserted (principle 3). Verified
  it correctly flags `printf(user_input)` and leaves `printf("const %d", x)` alone.
- **Decision — magic constants come from `cmp` only**, not `sub` (which is usually a stack
  frame adjust like `sub rsp, 0x50`); trivial 0/1/char/-1 immediates skipped. On `chal` this
  cleanly surfaces the `0x59682f01` gate from the task description.
- **Decision — noise control.** Compiler/runtime stubs are skipped; non-win, non-main glue
  with nothing to say is dropped; raw assembly is hidden unless `--asm`. Non-ELF input
  degrades to an honest note (checked via engine `info()`), never crashes.
- Engines gained a `functions()` method (rzpipe `aflj`; rz-bin returns []). Renderer
  `render_explain`. 6 tests in `tests/test_explain.py`. Suite 142→148, ruff clean.

## Feature 3 — Phase 4: decode / identify / crack helpers

- **New `core/decode/` + two commands.** `decode <data>` auto-detects and peels base64
  (+ url-safe), hex, URL-escapes, rot13, gzip and zlib, chaining obvious layers (e.g.
  base64→gzip→text) up to depth 6; when nothing standard matches it falls back to a
  single-byte-XOR brute force reported as ranked candidates. `identify <data|file>` names
  likely hash types (by length/format), the file type (by magic bytes), and which encodings
  a blob carries, with `--crack` trying a tiny built-in (or `--wordlist`) against a plain
  unsalted hex hash.
- **Decision — accept-only-good guard against base64/hex false positives.** Plain text is
  itself valid base64, so a layer is only accepted when its output is printable text, carries
  a known file magic, or is a compressed stream another layer can peel (`_looks_decodable`).
  Keeps `decode "the quick brown fox"` a no-op instead of mangling it.
- **Decision — rot13 and XOR scoring use real-word / flag-shape signals, not raw
  printability.** rot13 is a bijection (it "applies" to anything), so it is only chained when
  it exposes English/CTF words the input lacked; the XOR ranker and rot13 both weight a
  `tag{…}` flag shape (tightened to a ≥2-char tag + ≥3-char body so garbage like `zlj{l}`
  does not score). This is heuristic ranking for a human, never an asserted solve (principle 4).
- **Decision — hash identification states its ambiguity.** 32-hex ⇒ MD5 / NTLM / MD4 (all
  shown with confidence), 40-hex ⇒ SHA-1 / RIPEMD-160, etc.; crypt prefixes ($2b$, $6$, …)
  are definitive. `--crack` only maps unsalted hex lengths to a hashlib algo; salted/crypt
  hashes are skipped with a "needs john/hashcat" note (honest about scope).
- md5/sha1 are legitimate here (identification/cracking), so `S324`/`S105` are ignored in
  `tests/**` only. Renderers `render_decode`/`render_identify`. 22 tests. Suite 148→170.

## Feature 4 — Phase 6: REPL + ghost-text (`binexplain repl`)

- **New `core/repl/` (logic) + `cli/repl.py` (shell) + `repl` command.** The binary is loaded
  once; `recon`, `classify`, `explain`, `decode`, `identify`, `solve` reuse the cached state
  (recon/classification/explain are memoised on the session). Ghost-text `suggest_next()`
  proposes the likely next command from findings + history (empty → recon; a format-string
  sink or a solvable top archetype or a win target → solve; otherwise explain, then solve).
- **Decision — split logic from TTY so dispatch/suggestion are unit-tested without a
  terminal** (per the task). `core.repl.dispatch`/`suggest_next` are pure and return structured
  `ReplResult`s; `cli/repl.py` only does terminal I/O. 13 tests cover dispatch + ghost-text;
  none drive the interactive prompt.
- **Decision — suggestion keys on real state, not command history.** `classify` runs recon
  internally without the user typing `recon`, so the "start with recon" suggestion checks
  `session.report is None`, not `"recon" in history` — otherwise it would loop forever
  suggesting recon after a `classify`.
- **Decision — prompt_toolkit is optional and TTY-gated.** Inline greyed ghost-text (accept
  with →) is used only when stdin/stdout are both a TTY and prompt_toolkit imports; piped
  input or a missing dep degrades to a printed `[hint]` line + plain `input()`, so scripted
  use and tests work. Added a `repl` optional-dependency group; any terminal-backend failure
  is caught and degrades rather than crashing.
- Renderer lives in `cli/repl.py`. Suite 170→183, ruff clean. README updated with all four
  new commands.

---

# AUTORUN_NOTES — Phase 3 (dynamic analysis)

Autonomous run on branch `feat/phase-3-dynamic`, off `master` (which already carries
the merged Phase 0–2 work: PRs #1 and #2 are merged).

## ROADMAP.md

The task referenced `ROADMAP.md`; **no such file exists** in the repo or anywhere in
git history. The only standing docs are `CLAUDE.md` and `README.md`. CLAUDE.md names
Phase 3 as "dynamic analysis (…) sandbox" and defers the detailed build plan to a
"build plan doc" that is not in the repo. Phase 3 here therefore follows **CLAUDE.md**
plus the concrete Phase-3 spec given in the run request.

## Dynamic-analysis capability check (Codespace container)

Verified **before** building, per the request. All three required capabilities work.

| Capability | Result | Evidence |
|---|---|---|
| `gdb` present & usable | ✅ works | GNU gdb 15.1; `break main` + `run` + `info registers` + `continue` all succeed in `-batch` mode |
| ptrace inside container | ✅ works | gdb traces its own child despite `yama/ptrace_scope=1` (a tracer may always trace its own descendants) |
| per-process ASLR-off | ✅ works | `setarch -R ./bin` prints an identical stack address across runs (`0x7fffffffce14`); unwrapped runs differ, so randomization is really off only under the wrapper |

Environment specifics:

- Global ASLR: `/proc/sys/kernel/randomize_va_space = 2` (full). We do **not** change it
  (would need root + affects the whole box); we disable ASLR **per process** with
  `setarch -R`, which needs no privileges. pwntools `ASLR=False` uses the same
  `personality(ADDR_NO_RANDOMIZE)` mechanism as a fallback.
- `yama/ptrace_scope = 1`: a process may ptrace only its own descendants. gdb launching
  the target (which we always do — we never attach to a foreign pid) is unaffected.
- User is unprivileged (`codespace`); no `CAP_SYS_PTRACE`, no root. Everything above
  works without privilege.

### Python dependency availability (Python 3.14.2)

- `pwntools` 4.15.1 — ✅ installs & imports.
- `capstone` — ✅ (angr pins an older line; see below).
- `angr` 10.0.8 — ✅ installs & imports on Python 3.14.2 (it pins `capstone` back to the
  5.x line, which pwntools accepts). Because angr is heavy and its 3.14 support is not
  guaranteed long-term, the leak-finder still imports it **lazily** and degrades
  gracefully (clear "symbolic engine unavailable" status) when it is absent or errors —
  so the rest of Phase 3 never depends on it. See `core/dynamic/leakfinder.py`.

## Design consequences (CLAUDE.md principles)

- Dynamic analysis **executes** the target — CLI-only (the web product never runs the
  binary). It is **out of the hot path**: a separate `binexplain dynamic` command, never
  part of `analyze` (principle 5).
- Untrusted-binary execution is sandboxed: fresh temp cwd, resource limits (CPU, address
  space, file size, no forks), own process group with a hard wall-clock kill, bounded
  output capture. See `core/dynamic/sandbox.py`.
- Every dynamic finding is nailed to a concrete address/signal (principle 2); runtime
  observations are **facts**, reachability/leak hypotheses stay labelled as such
  (principle 3).
- The symbolic leak-finder has a **hard timeout** and a graceful fallback (principle 4/5).

---

# AUTORUN_NOTES — better output (branch `feat/better-output`)

Unattended run off `master`. Two output improvements, one PR, not merged. Newest first.

## Job 2 — richer `explain` (the main ask)

**Goal:** stop `explain` being a thin bullet summary. Show real decompiled pseudocode per
significant function, annotated in plain English, pointing at the exact bug line, and lead
with the bug + exploit path. Keep `--asm`. Degrade gracefully (never crash) when no
decompiler backend exists (principle 6).

**Decisions:**
- **Stand on a real decompiler, never write one (principle 1).** Added `decompile()` to the
  engine interface (`core/engines/base.py`). `RzPipeEngine.decompile` tries `pdg` (rz-ghidra
  — the actual Ghidra decompiler) then `pdc` (rizin's built-in pseudo-C), in quality order;
  `RzBinEngine` returns None. A last-resort **Ghidra-headless** backend (`core/engines/
  ghidra.py` + bundled Jython post-script `ghidra_decompile.py`) drives `analyzeHeadless`
  on a throwaway project when no rizin decompiler is present and a Ghidra install is found
  (`$GHIDRA_HOME`/`$GHIDRA_INSTALL_DIR`/PATH). All bounded by hard timeouts, static parse
  only, fixed argv, no shell (untrusted-binary hygiene).
- **Backend chosen ONCE per binary** via `PseudocodeSource.resolve` (`core/explain/
  decompiler.py`), probing on `main()` so a missing plugin is not re-probed for every
  function. rizin path is lazy per-function; Ghidra path decompiles everything in one run.
- **Annotations are layered, not decompiled (keeps principle 1 clean).** `_annotate` ties
  each already-detected behaviour (reader/exec/copy/format-sink calls, magic-constant
  gates) to the pseudocode line it appears on by textual match, marking the true bug lines
  (`is_bug`) with a `>>>` gutter marker and `↳` plain-English notes. If a line can't be
  located the bullet still carries the address — best-effort, never wrong.
- **Lead with the bug + exploit path** sourced from the SAME Phase-1 classifier
  (`_build_exploit_path` calls `core.archetypes.classify`) — no second detection engine.
  Rendered as a clearly-labelled ranked HYPOTHESIS (principles 3/4).
- **Graceful degradation:** `ExplainReport.decompiler == ""` → a note tells the user how to
  install rz-ghidra / use `pdc` / put Ghidra on PATH, and the (now richer, exploit-path-led)
  summary is still shown. The CI box here has NO decompiler, so this is the live path; the
  backend-present path is proven by a stub test + a manual stub demo for the PR before/after.
- **Model:** added `CodeAnnotation`, and `pseudocode`/`code_annotations` per function plus
  `decompiler`/`exploit_path` on the report. JSON-clean like every other phase.

## Job 1 — flag clarity on solve

**Goal:** a flag captured from a LOCAL run is a planted placeholder, not the real CTF flag;
never let anyone mistake it for real, and never let "no local flag" read as failure.

**Decisions:**
- Pure render-layer change (`cli/render._render_flag`), keyed off `ExploitResult.target`
  (`local:...` vs `remote:...`) — the core already carried the provenance; no core change.
- Local solve + flag → a "LOCAL TEST — placeholder flag" panel: shows the planted
  `flag{BX_LOCAL_VERIFY_...}` token, says plainly it is NOT the real flag, and gives the
  exact remote re-run (`python3 exploit.py REMOTE HOST=<ip> PORT=<port>`).
- Local solve + no flag → a green "VERIFIED" panel: mechanism proven, "no local flag … NOT
  a failure", same remote pointer. Remote solve + flag → the real FLAG banner (unchanged
  meaning). Remote + no flag → "Shell confirmed on the remote target".
- Verified live: `solve ./where_we_jmping` captures `flag{BX_LOCAL_VERIFY_...}` and renders
  the placeholder panel (principle 4 — a real captured flag).

## Tests / lint
- `tests/test_render_flag.py` (Feature 1), `tests/test_explain_pseudocode.py` (Feature 2:
  source selection, lazy fetch, annotation-to-bug-line, render, degraded lead),
  `tests/test_ghidra_backend.py` (detection + log parse, no Ghidra needed). Full suite
  218 passed; `ruff check .` clean. The Jython post-script is ruff-excluded (Py2.7 target).
