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
