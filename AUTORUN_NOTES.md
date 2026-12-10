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
