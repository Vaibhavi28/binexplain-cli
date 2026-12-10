# BinExplain CLI

A fast CTF binary-exploitation analysis workbench for the terminal — the command-line companion to [BinExplain](https://binexplain.com).

Where the web version is a patient learning tool, the CLI is built for **speed under a CTF clock**: point it at a binary, get everything known about it instantly, get pointed at the exploit.

> Status: Phases 0–2 complete.
> - **Phase 0** — static recon engine (facts, checksec, dangerous imports, strings, symbols, sections, ROP gadgets, input-reader call-site disasm), `--json`, graceful degradation on any input.
> - **Phase 1** — declarative archetype classification: a ranked set of exploit hypotheses (ret2win, ret2shellcode, ret2libc, plain ROP, format-string, ret2dlresolve, SROP, canary-leak), each with evidence, a confidence tier, and explicit unknowns. Heap family is flag-only.
> - **Phase 2** — eval harness: a labeled corpus with per-label precision/recall and a confusion matrix (`binexplain eval`).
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
# (later phases: pip install -e ".[analysis]" for capstone/pwntools/ropgadget)

rizin -v        # sanity check
pytest
binexplain version
```

## Layout

```
core/    shared analysis library (web app imports the same core)
cli/     the terminal front end
tests/
```

See `CLAUDE.md` for the full architecture and phased plan.

## License

Apache-2.0
