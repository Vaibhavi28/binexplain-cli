# BinExplain CLI — Roadmap

Status of the fast, dense CTF binary-exploitation workbench. Legend: ✅ **done** ·
🚧 **in progress** · 📋 **planned**.

The whole plan honors the design principles in [`CLAUDE.md`](./CLAUDE.md): stand on existing
engines (rizin/angr/Capstone/pwntools/ROPgadget), nail every claim to concrete evidence,
label facts vs hypotheses, never fake a solve, and keep slow/probabilistic work off the
hot path.

---

## Shipped

### ✅ Phase 0 — Recon engine
Static facts, instant, `--json`, works on 100% of inputs: file/arch/linking/stripped;
checksec (NX/PIE/RELRO/canary/FORTIFY); dangerous imports; strings of interest; symbols;
sections; gadgets; auto-disasm of input-reading functions.

### ✅ Phase 1 — Archetype classification
Declarative, evidence-paired detectors for the high-confidence static classes: ret2win,
ret2libc, plain ROP, ret2shellcode, format string, ret2dlresolve, SROP, canary-leak.
Confidence tiers; a **ranked set** with evidence, not a single label; heap family stays
smell-only (never auto-classified).

### ✅ Phase 2 — Eval harness
Labeled corpus with ground truth decided independently of the classifier; per-label
precision/recall and a confusion matrix (`binexplain eval`); runnable on every change.

### ✅ Phase 3 — Dynamic analysis
The CLI executes the target in a sandbox (the web product never does): sandboxed baseline
run; gdb crash trace (control-flow-hijack vs data fault); win-function redirect probing;
an opt-in angr leak-finder (`--symbolic`) under a hard timeout with graceful fallback.

### ✅ Phase 5 — Autopwn (exploitation assist)
`binexplain autopwn`: for the bounded classes (**ret2win, textbook ret2libc, simple
format-string GOT overwrite, plain ROP**) it auto-builds a pwntools exploit, **solves →
runs → verifies** a real flag or shell sentinel before reporting it. Offset via
cyclic-pattern crash; libc resolved from a runtime leak; per-reader bad-char detection.
Local or remote (`--remote host:port`).

### ✅ Autopwn v2 — solver-first
Autopwn reports only what it verified, and solves more on its own.
- ✅ Leak-based auto-solve: perform the leak at runtime, resolve libc/PIE base, build and
  run the second-stage `ret2system`/one-gadget chain.
- ✅ angr symbolic-execution fallback for input-driven challenges (reach a win/flag
  function by the right input, under a hard timeout).
- ✅ Auto-fill the saved-RIP offset into every generated exploit.
- ✅ Solve-by-default: on failure print a one-line `unsolved: <blocker>`, not a scaffold.
- ✅ Scaffold moved behind an opt-in `--scaffold` flag.

### ✅ Autopwn v2.1
- ✅ Partial-overwrite ret2win for PIE: overwrite only the saved RIP's low bytes to land
  on an in-image win/flag function, bruting the single unknown nibble — no base leak.
- ✅ `one_gadget` in the solve path: after a libc leak resolves the base, each one-gadget
  is tried as a one-shot `execve("/bin/sh")` **before** the full ret2system chain
  (graceful skip when `one_gadget` isn't installed).
- ✅ Bounded local-variable overwrite: overflow up to a gate variable and stamp the magic
  value a `cmp` tests, unlocking the flag path with no control-flow hijack.
- ✅ A single `binexplain solve` command: recon → classify → dynamic → autopwn, end to
  end, printing the captured flag or a one-line blocker.

---

## Planned

### 📋 Plain-language analyst track
A friendly, human-readable view for operators who don't live in a disassembler:
decompilation and cross-references **borrowed from Ghidra** (we conduct existing engines,
not rebuild them — principle 1), rendered in plain language alongside the dense facts.

### 📋 Phase 4 — Decode / hash helpers
Encoding auto-decode (base64/hex/rot) and hash identification — opt-in, off the hot path
(slow/probabilistic work like hash cracking stays explicit).

### 📋 Phase 6 — REPL + ghost-text
Interactive session (`prompt_toolkit`) with inline ghost-text suggestions on top of the
one-shot analysis.

### 📋 Polish
- 📋 `doctor` command — check for the engines/tools the workbench can use and report gaps.
- 📋 Snapshots — save/restore an analysis so a session can be resumed.
- 📋 RAG "resembles writeup X" — surface similar known challenges/writeups as a hypothesis
  (clearly labeled, never on the hot path).
- 📋 MCP interface — expose the core to agents/tools over MCP.
