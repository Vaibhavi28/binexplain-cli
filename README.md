# BinExplain CLI

A terminal tool that analyzes and exploits CTF binaries, fast, in plain language.

Point it at a binary and it tells you what the binary does in plain words, works out the likely way to exploit it, and where it can, builds the exploit, runs it, and checks that it actually captured a flag. It is the command-line companion to [BinExplain](https://binexplain.com). The web version is built for learning. The CLI is built for speed during a CTF.

It wraps the engines people already use (rizin, Ghidra, angr, pwntools, AFL++) behind one simple interface, so you get the answer without juggling five separate tools.

## Honest numbers

- About **83% of challenges solved end to end** on a generated benchmark. A challenge only counts as solved when the tool captures the exact flag.
- **98.4% accuracy** at naming the exploit type, measured on a 63-binary set.
- **331 automated tests.**

The benchmark uses binaries the tool generates itself. A benchmark on real challenge binaries is planned.

## What it can do

**Understand a binary**
- `analyze` gives instant static facts, protections, and a ranked guess at the exploit type.
- `explain` walks through each function in plain English, with the bug line and the important values pointed out.
- `trace` runs the binary and tells you in plain words what it actually did: which files it opened, which strings it checked your input against, which commands it ran.
- `decode` and `identify` decode common encodings (base64, hex, and more) and identify hashes and file types.

**Find bugs**
- `dynamic` runs the binary in a sandbox and watches how it crashes.
- `fuzz` throws inputs at the binary with AFL++ to find crashes, then grades how exploitable each crash looks.
- `heap` spots heap bugs (use-after-free, double-free, overflow) and explains what each one lets an attacker do. This is detection and guidance only. It does not auto-solve heap.

**Exploit**
- `solve` is the one-button command. It runs the whole pipeline and prints either the captured flag or a plain `unsolved: <reason>`.
- `autopwn` builds the exploit, fires it, and only reports a win after it captures a real flag or shell. It works locally or against a remote service.

It handles the common exploit types automatically: ret2win, ret2libc, ROP, format string, SROP, stack pivot, variable overwrite, control redirect, and ret2dlresolve. When a challenge is out of reach, it still gives you the analysis and the next step instead of failing quietly.

## How it is built

- It stands on existing engines (rizin, Ghidra, angr, pwntools, AFL++) instead of rebuilding them.
- It shows the evidence behind every claim and keeps facts separate from guesses.
- It never reports a solve it has not verified, and it never hangs.

See `CLAUDE.md` for the full design principles.

## Scope and limits

Being clear about where the line is:

- **x86-64 ELF only.** No Windows, macOS, or ARM.
- **Heap is detection and guidance, not auto-solve.**
- **Known exploit types only.** It is not a bug hunter for novel or zero-day bugs.
- **No faked results.** It reports a solve only after it captures the real flag or shell. Otherwise it says `unsolved: <reason>`.

## Setup

The easiest path is the included dev container (Codespaces or VS Code). It installs the engines for you.

Manual setup on Linux:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# recon needs rizin on PATH plus the rzpipe binding
bash .devcontainer/install-rizin.sh
pip install rzpipe

# dynamic analysis and exploitation need gdb, plus these extras
pip install -e ".[analysis]"   # capstone, pwntools, ropgadget
pip install -e ".[symbolic]"   # angr (optional, heavy)

pytest
binexplain version
```

## Usage

```bash
# understand
binexplain analyze ./target          # static recon + ranked exploit guess (instant)
binexplain explain ./target          # plain-language walkthrough of each function
binexplain trace ./target            # run it and explain what it did, in plain words
binexplain decode "<data>"           # auto-decode base64, hex, url, rot13, gzip, xor
binexplain identify "<data|hash>"    # hash type, file type, encodings present

# find bugs
binexplain dynamic ./target          # run in a sandbox and watch how it crashes
binexplain fuzz ./target             # AFL++ crash discovery + exploitability grade
binexplain heap ./target             # detect and explain heap bugs (assist only)

# exploit
binexplain solve ./target            # one shot: analyze, find the bug, build and fire the exploit
binexplain solve ./target --fuzz     # fuzz first, then chain a usable crash into the solve
binexplain autopwn ./target          # build, fire, and verify a flag or shell
binexplain autopwn ./target --remote host:port   # fire at a remote service

binexplain repl ./target             # interactive session with next-step suggestions
```

Run `binexplain <command> --help` for the full options on any command.

## Layout

```
core/   shared analysis library (the web app imports the same core)
cli/    the terminal front end
tests/
```

## License

Apache-2.0
