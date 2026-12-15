# BinExplain CLI — project context for Claude Code

This file is standing context for every Claude Code session. Read it before acting.

## What this is

A command-line companion to the BinExplain web tool, for CTF binary exploitation **under time pressure**. The web version is a patient learning tool; this CLI is a fast, dense analysis workbench: point it at a binary, get everything known about it instantly, get pointed at (and optionally auto-fired toward) the exploit.

Two products, ONE shared core:

| | Web version | CLI version (this repo) |
|---|---|---|
| Value | Learning | Speed |
| Pace | Slow, guiding, hints | Instant, everything-at-once |
| Executes the binary? | Never (static only) | Yes, in a sandbox |
| LLM in the loop? | Yes (RAG + generation) | Out of the hot path (opt-in only) |

## Design principles — DO NOT VIOLATE

1. **Stand on existing engines, don't rebuild them.** We do NOT write a disassembler/decompiler. We wrap rizin/radare2, angr, Capstone, pwntools, ROPgadget/ropper. Our code is the conductor on top. We are not competing with Ghidra/IDA/Binary Ninja — different category.

2. **Evidence specificity is the anti-generic rule.** Every claim nailed to a concrete address/offset/signal. Never "may contain a buffer overflow." Always "gets() at 0x4011a6 reads into a 64-byte buffer; saved RIP at offset 72; win() at 0x401196 -> ret2win." If a finding can't cite evidence, it stays a low-confidence "smell," not an assertion.

3. **Facts vs hypotheses — label them differently.**
   - Facts (deterministic, 100%): file type, protections, imports, gadgets, function addresses. Shown as fact.
   - Hypotheses (probabilistic even with the full binary): which exploit path applies, reachability, which heap house. Static code underdetermines runtime — that's why confidence exists, not because we lack the code.
   - A binary is NOT one type. Output is a RANKED SET with evidence, not a single label.

4. **Honesty over flash.** Never oversell. Confidence tiers visible. Auto-fire only fires on classes where it's reliable; falls back to "here's the scaffold, you drive" everywhere else.

5. **Speed discipline.** Deterministic + instant -> hot path. Probabilistic + slow (LLM, hash cracking, symbolic execution) -> explicit opt-in, OUT of the hot path. A slow call in the default run kills the tool for live CTF.

6. **Never fail silently.** On ANY binary, the tool must always return something useful — recon, classification, a plain-language explain, and an honest next-step — even when it can't auto-solve. It may not solve every binary, but it must never crash, hang, or return nothing. An honest "unsolved: <blocker>" plus a human-readable path is a success, not a failure.

## Architecture

```
core/          # shared library — the brain, no UI. Web app imports the SAME core.
  recon/       # static facts (checksec, imports, strings, symbols, gadgets)
  archetypes/  # declarative vuln detectors (preloaded + user-added, SAME format)
  engines/     # thin wrappers: rizin, angr, capstone, ropper, pwntools
  decode/      # encoding auto-decode (base64/hex/rot), hash identify
  eval/        # benchmark harness + labeled test set
cli/           # CLI front end (one-shot + REPL), imports core
tests/
```

NEVER fork the core. Web and CLI share one library. Two copies of detection logic = rot.

## Build order — v1 = Phases 0-2. Ship that before anything else.

- **Phase 0 (now):** recon engine. file/arch/linking/stripped; checksec (NX/PIE/RELRO/canary/FORTIFY); dangerous imports; strings of interest; symbols; sections; gadgets; auto-disasm of input-reading funcs. Dense, instant, --json. Works on 100% of inputs.
- **Phase 1:** declarative archetype detectors for high-confidence static classes (ret2win, ret2libc, plain ROP, ret2shellcode, format string, ret2dlresolve, SROP, canary-leak). Confidence tiers + evidence pairing. Heap family = smell-only, never auto-classify.
- **Phase 2:** eval harness. 50-60 labeled binaries, precision/recall + confusion matrix, run on every change. DO NOT SKIP. This proves the core works before building more.
- Phases 3-6 (dynamic analysis, decode/hash, exploitation assist, REPL+ghost-text) come AFTER v1 ships and the core is validated. See the build plan doc.

## Working rules for Claude Code

- One phase per session. Don't sprawl across phases.
- Plan mode first (Shift+Tab), review the plan, approve before edits.
- Review diffs before accepting. User owns planning/review; you do the typing.
- Tests with pytest for every module. Commit per working increment with real messages (feat(recon): ...). Tag milestones.
- Deterministic/fast work stays in the hot path; slow/probabilistic work is opt-in. Respect principle 5 in every design choice.
- After every feature change, update the gitignored STUDY.md with any new concepts, techniques, or commands, in the same beginner-friendly style.

## Stack

Python 3.11+, Typer (CLI), rich (output), prompt_toolkit (REPL, later), rizin+r2pipe, angr (timeouts), pwntools, Capstone, ROPgadget/ropper, pytest. Optional local model via Ollama (never in CLI hot path).
