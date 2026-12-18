"""Seed-corpus preparation for a fuzzing campaign.

AFL needs at least one seed that does NOT crash the target (it aborts otherwise), and a
good seed makes a blind/black-box search far more likely to reach the bug inside a tight
budget. We synthesize a small, varied set — short printable strings plus a graduated
ladder of increasing-length filler — so that:

* coverage-guided modes have a few distinct starting shapes to expand from, and
* a blind havoc search starts close to the overflow boundary (one "grow" mutation of a
  near-boundary seed tips a vulnerable fixed buffer over), which is what rescues the
  no-coverage fallback.

We never write a seed that is known to crash; the conductor sandboxes the seeds first and
hands any crasher straight to triage instead (that is already a discovery, no fuzzing
needed).
"""

from __future__ import annotations

import os
from pathlib import Path

# A graduated ladder of filler lengths. Short entries keep the search cheap; the larger
# ones sit near a typical small-buffer boundary so one mutation overflows it. Kept modest
# so no single seed is itself likely to crash a normal program.
_LADDER = (4, 16, 32, 48, 64)


def _default_seeds() -> list[bytes]:
    seeds: list[bytes] = [b"0\n", b"aaaa\n"]
    seeds += [b"A" * n for n in _LADDER]
    return seeds


def prepare_seeds(dest: str, *, corpus_dir: str | None = None) -> int:
    """Populate ``dest`` with seed files. Returns the number written.

    If ``corpus_dir`` is given, its regular files are copied in (a user-supplied corpus
    always wins). Otherwise a synthetic default set is written.
    """
    dpath = Path(dest)
    dpath.mkdir(parents=True, exist_ok=True)

    written = 0
    if corpus_dir and Path(corpus_dir).is_dir():
        for entry in sorted(Path(corpus_dir).iterdir()):
            if not entry.is_file():
                continue
            try:
                data = entry.read_bytes()
            except OSError:
                continue
            (dpath / f"seed{written:04d}").write_bytes(data)
            written += 1

    if written == 0:
        for i, data in enumerate(_default_seeds()):
            (dpath / f"seed{i:04d}").write_bytes(data)
            written += 1

    return written


def load_seed_bytes(seeds_dir: str) -> list[bytes]:
    """Read back the seed bytes written to ``seeds_dir`` (for the pre-fuzz sandbox pass)."""
    out: list[bytes] = []
    d = Path(seeds_dir)
    if not d.is_dir():
        return out
    for entry in sorted(d.iterdir()):
        if entry.is_file():
            try:
                out.append(entry.read_bytes())
            except OSError:
                continue
    return out


def drop_seed(seeds_dir: str, data: bytes) -> None:
    """Remove the seed file whose bytes equal ``data`` (a seed that crashed the target)."""
    d = Path(seeds_dir)
    if not d.is_dir():
        return
    for entry in list(d.iterdir()):
        if not entry.is_file():
            continue
        try:
            if entry.read_bytes() == data:
                os.remove(entry)
        except OSError:
            continue
