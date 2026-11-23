# BinExplain CLI

A fast CTF binary-exploitation analysis workbench for the terminal — the command-line companion to [BinExplain](https://binexplain.com).

Where the web version is a patient learning tool, the CLI is built for **speed under a CTF clock**: point it at a binary, get everything known about it instantly, get pointed at the exploit.

> Status: Phase 0 (scaffold). Recon engine in progress. See `CLAUDE.md` for design principles and the build plan.

## Design in one line

Stand on existing engines (rizin, angr, pwntools), add the intelligence layer on top, show evidence beside every claim, and never oversell what static analysis can prove.

## Dev setup (Linux)

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
# Phase 0 recon also needs the rizin system package + analysis extras:
#   sudo apt install rizin        # or build from source
#   pip install -e ".[analysis]"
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
