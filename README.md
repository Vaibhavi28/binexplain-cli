# BinExplain CLI

A fast CTF binary-exploitation analysis workbench for the terminal — the command-line companion to [BinExplain](https://binexplain.com).

Where the web version is a patient learning tool, the CLI is built for **speed under a CTF clock**: point it at a binary, get everything known about it instantly, get pointed at the exploit.

**Honest numbers:** ~83% end-to-end solve rate on the multi-tier generated benchmark (a case counts only when `solve` captures the exact sentinel flag), 98.4% classification accuracy on the 63-binary eval corpus, 331 tests passing.

> Status: recon, classification, eval harness, dynamic analysis, decode/identify, REPL, autopwn, fuzzing, and heap detection are all in. (331 tests.)
> - **Phase 0** — static recon engine (facts, checksec, dangerous imports, strings, symbols, sections, ROP gadgets, input-reader call-site disasm), `--json`, graceful degradation on any input.
> - **Phase 1** — declarative archetype classification: a ranked set of exploit hypotheses (ret2win, ret2shellcode, ret2libc, plain ROP, format-string, ret2dlresolve, SROP, canary-leak), each with evidence, a confidence tier, and explicit unknowns. Heap family is flag-only.
> - **Phase 2** — eval harness: a labeled corpus with per-label precision/recall and a confusion matrix (`binexplain eval`). A separate **solve benchmark** (`binexplain bench`) compiles a fresh, randomised corpus (several variants per archetype, each with a unique sentinel flag, built with per-case protections) and measures the **real end-to-end solve rate** — a case counts only when `solve` captures that exact sentinel — reporting the rate per archetype, **per twist level** (clean → parameterized → multistage), and overall plus every miss's honest blocker.
> - **Phase 3** — dynamic analysis (`binexplain dynamic`): the CLI *executes* the target in a sandbox (the web product never does). Sandboxed baseline run + gdb crash trace (control-flow-hijack vs data fault), **win-function redirect probing** (rank real function entries by leak-likelihood, redirect execution into them under gdb, capture stdout + a crashed? flag per function), and an opt-in **angr leak-finder** (`--symbolic`) under a hard timeout with a graceful fallback. See `AUTORUN_NOTES.md` for the Codespaces capability check.
> - **Phase 5** — exploitation assist / autopwn (`binexplain autopwn`), **solver-first**: for the bounded classes (**ret2win, textbook ret2libc, format-string GOT overwrite, plain ROP, SROP, stack pivot, ret2dlresolve**) it auto-builds a pwntools exploit, fires it, and **verifies a real flag/shell before reporting it** — offset auto-found via cyclic-pattern crash and filled into every script, libc resolved from a runtime leak then **one-gadget execve("/bin/sh") tried before the full ret2system chain**, per-reader bad-char detection. **SROP** forges a `SigreturnFrame` for the register-starved overflow (no `pop rdi/rsi/rdx`); **stack pivot** stages a full execve chain in a writable global and pivots `rsp` there with `pop rsp` when the overflow is too small for the chain; **ret2dlresolve** forges the linker's resolver structures with no leak (honest about glibc ≥ ~2.35 hardening — it still emits the complete runnable chain). The **format-string** solver redirects `printf@GOT` *or* a post-format call like `exit@GOT`, so a single non-loop `printf` still solves. **PIE ret2win by partial overwrite** — stamp only the saved RIP's low bytes to land on an in-image win/flag function, bruting the single unknown nibble, no base leak. A **bounded local-variable overwrite** solves "stamp the magic local" challenges. An **angr symbolic fallback** solves input-driven challenges. **`--deep`** trades time for coverage (wider budgets, more strategies; still a hard global timeout). The one-shot **`binexplain solve`** runs recon → classify → dynamic → autopwn end to end, and the displayed ranking is reconciled to lead with the archetype that actually solved. If it can't solve, it prints a one-line **`unsolved: <blocker>`** (never a faked solve); pass **`--scaffold`** for a runnable "you drive" script instead. Local or remote (`--remote host:port`).
> - **Fuzzing** (`binexplain fuzz`) — coverage-guided bug **discovery** on a source-less binary: drives **AFL++** for a time-budgeted campaign, collects unique crashes, and **triages** each one (signal, RIP/register control, write primitive) into an honest exploitability grade (**likely → maybe → unlikely**). Executes the target; opt-in and bounded (never on the static hot path); a budget with no crash is reported plainly, not as a failure. **`solve --fuzz`** chains it in: a discovery pass runs first and, if a crash gives RIP control, it's fed straight into autopwn.
> - **Heap** (`binexplain heap`) — **assist-only** detection of heap-bug patterns (use-after-free, double-free, heap overflow, dangling pointers). Each finding names the allocator **primitive** it yields and the likely **house-of** technique, with concrete evidence and the human exploit path, and is honest about what static code underdetermines. Heap is **never auto-solved** (per the design rules); static by default, with an opt-in `--dynamic` run so glibc's own heap detector can corroborate a finding.
>
> See `CLAUDE.md` for design principles and the build plan.

## Design in one line

Stand on existing engines (rizin, angr, pwntools), add the intelligence layer on top, show evidence beside every claim, and never oversell what static analysis can prove.

## Dev setup (Linux)

The recon engine wraps **rizin**. The provided dev container installs it
reproducibly (rizin is not in the Ubuntu 24.04 apt repos), so the simplest path is to
open the repo in the container and let `.devcontainer/post-create.sh` provision
everything.

Manual setup:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# Phase 0 recon needs rizin on PATH plus the rzpipe binding:
bash .devcontainer/install-rizin.sh   # installs the official static release to /opt/rizin
pip install rzpipe

# Phase 3 dynamic analysis needs gdb on PATH (and setarch for ASLR-off, both standard
# on Linux). For the win-probe/tracer plus the symbolic leak-finder:
pip install -e ".[analysis]"          # capstone / pwntools / ropgadget
pip install -e ".[symbolic]"          # angr (heavy; the leak-finder degrades without it)

rizin -v        # sanity check
pytest
binexplain version
```

## Usage

```bash
binexplain analyze ./target            # static recon + ranked exploit hypotheses (instant)
binexplain analyze ./target --json     # same, machine-readable
binexplain heap ./target               # assist-only: UAF / double-free / heap-overflow + house-of
binexplain heap ./target --dynamic     # also RUN it so glibc's heap detector can corroborate
binexplain eval                        # run the labeled eval corpus (classification accuracy)
binexplain bench                       # solve benchmark: REAL end-to-end flag-capture rate
binexplain bench --seed 7 --keep       # reproducible corpus, kept on disk for inspection
binexplain dynamic ./target            # EXECUTE in a sandbox: run + crash trace + win-probe
binexplain dynamic ./target --symbolic # also run the angr leak-finder (slow; hard timeout)
binexplain dynamic ./target --stdin in.bin   # feed in.bin to the target's stdin
binexplain trace ./target              # RUN it under strace+ltrace, in plain layman words
binexplain trace ./target --stdin in.txt     # feed stdin (else it's closed so it can't hang)
binexplain trace ./target --raw        # also show the exact strace/ltrace lines
binexplain fuzz ./target               # AFL++ discovery pass: find crashes + triage exploitability
binexplain fuzz ./target --budget 120 --first   # longer campaign, stop at the first crash
binexplain solve ./target              # ONE shot: recon -> classify -> dynamic -> autopwn
binexplain solve ./target --deep       # trade time for coverage (wider budgets, more strategies)
binexplain solve ./target --fuzz       # fuzz FIRST, chain a crash with RIP control into the solve
binexplain solve ./target -e FLAG=flag{x}        # plant an env var for a getenv-based chal
binexplain autopwn ./target            # solve + fire + verify a flag/shell, or 'unsolved: <blocker>'
binexplain autopwn ./target --remote host:port   # fire at a remote nc service
binexplain autopwn ./target --scaffold           # on an unsolved run, emit a 'you drive' script
binexplain autopwn ./target --script-only -o x.py  # just generate the pwntools script
binexplain explain ./target            # plain-language walkthrough of each function (static)
binexplain explain ./target --asm      # same, with the raw disassembly shown
binexplain decode "<data>"             # auto-decode base64/hex/url/rot13/gzip/zlib (+XOR brute)
binexplain identify "<data|hash|file>" # hash type / file type / encodings present
binexplain identify "<hash>" --crack   # also try a tiny wordlist against an unsalted hex hash
binexplain repl ./target               # interactive: load once, run the above with ghost-text
```

`solve` is the end-to-end driver — it runs the whole stack and prints the captured flag
or a one-line blocker; `analyze` / `dynamic` / `autopwn` stay available as the individual
steps. `solve`, `dynamic` and `autopwn` run the binary; they are deliberately separate
from `analyze`, so the static hot path stays instant and side-effect-free.

`explain` is the plain-language analyst track: a static, layman walkthrough that says what
each function does, who calls it, and the dangerous calls / magic constants / format-string
sinks it carries (raw assembly behind `--asm`). `trace` is the runtime companion to
`explain`: it *runs* the binary under strace + ltrace and tells you in everyday words what it
actually did — which files it opened (flag files flagged), which fixed strings it compared
your input against (passwords/keys), which commands it ran, what it read, and any network
activity — leading with the lines that matter for exploitation and keeping the raw tracer
output behind `--raw`. Like `dynamic` it executes the target (sandboxed, hard timeout, never
hangs) and is honest when a tracer is missing or can't attach (e.g. ltrace on a static
binary). `decode` / `identify` are the Phase-4
encoding/hash helpers (deterministic, instant, no network). `repl` loads the binary once and
runs all of the above interactively, keeping state, with ghost-text that suggests the likely
next command (e.g. `solve` once a bug is found); it uses prompt_toolkit when installed
(`pip install -e ".[repl]"`) and falls back to plain input otherwise.

## Scope and limits

Honest about where the line is:

- **x86-64 ELF only.** No Windows PE, no macOS Mach-O, no ARM/MIPS/other architectures.
- **Heap is assist-only.** It detects and explains heap bugs with evidence; it never auto-solves them.
- **No novel or zero-day bug classes.** It recognises and fires on known, bounded archetypes — it is not a bug-hunting oracle for anything new.
- **Never claims an unverified solve.** A solve is reported only after the exact flag/shell is captured and verified; otherwise it prints an honest `unsolved: <blocker>`.

## Layout

```
core/    shared analysis library (web app imports the same core)
cli/     the terminal front end
tests/
```

See `CLAUDE.md` for the full architecture and phased plan.

## License

Apache-2.0
