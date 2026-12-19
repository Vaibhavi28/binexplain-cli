"""Probe which runtime tracers the host has — cheap and cached.

We never *assume* a tracer is installed. strace ships in most images; ltrace often does not.
Each probe only looks on PATH (no target is run here), so the probe is instant.
"""

from __future__ import annotations

import functools
import shutil


@functools.lru_cache(maxsize=1)
def probe_tracers() -> dict[str, str | None]:
    """Return ``{"strace": <path or None>, "ltrace": <path or None>}``."""
    return {"strace": shutil.which("strace"), "ltrace": shutil.which("ltrace")}
