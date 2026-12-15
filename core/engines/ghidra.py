"""Ghidra headless decompiler — the last-resort backend when rizin has no decompiler.

CLAUDE.md principle 1: we do not write a decompiler, we wrap one. When neither rz-ghidra
(``pdg``) nor rizin's ``pdc`` is installed, but a full Ghidra distribution is on the box,
we drive its ``analyzeHeadless`` runner against a throwaway project and let the bundled
post-script (``ghidra_decompile.java``) dump every function's pseudocode. The post-script
is a Java GhidraScript that Ghidra compiles in-process: Ghidra 12.x dropped the embedded
Jython interpreter, so a Python post-script would now need the heavyweight PyGhidra/Jep
bridge, whereas a Java script needs nothing beyond the JDK Ghidra already requires.

This is strictly opt-in / best-effort and OUT of any hot path: Ghidra analysis is slow,
so it is only reached from ``explain`` (never ``analyze``) and only after the fast rizin
backends yield nothing. Everything here degrades to ``None`` rather than raising:
no Ghidra, a timeout, or a parse failure all simply mean "no pseudocode from this backend"
and the caller falls back to the plain-language summary (principle 6: never crash).
"""

from __future__ import annotations

import base64
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

# Delimiter the bundled post-script (ghidra_decompile.java, compiled and run by Ghidra —
# we never build it ourselves) prints before each function record. Kept in step with that
# script by hand; it is a fixed sentinel, not shared code.
MARKER = "<<<BXFUNC>>>"

# Ghidra headless on a CTF-sized binary is seconds-to-tens-of-seconds; bound it hard so a
# pathological input can never hang the tool (principle 5).
_HEADLESS_TIMEOUT = 90

_LABEL = "ghidra-headless"


def find_headless() -> str | None:
    """Locate Ghidra's ``analyzeHeadless`` launcher, or None if Ghidra is not installed.

    Checks ``$GHIDRA_HOME``/``$GHIDRA_INSTALL_DIR`` first (the conventional env vars), then
    a bare ``analyzeHeadless`` on PATH.
    """
    for env in ("GHIDRA_HOME", "GHIDRA_INSTALL_DIR"):
        root = os.environ.get(env)
        if root:
            cand = Path(root) / "support" / "analyzeHeadless"
            if cand.is_file() and os.access(cand, os.X_OK):
                return str(cand)
    return shutil.which("analyzeHeadless")


def available() -> bool:
    return find_headless() is not None


def _parse(stdout: str) -> dict[int, tuple[str, str]]:
    """Recover ``{entry_addr: (name, pseudocode)}`` from the headless log."""
    out: dict[int, tuple[str, str]] = {}
    for line in stdout.splitlines():
        idx = line.find(MARKER)
        if idx == -1:
            continue
        parts = line[idx + len(MARKER):].strip().split(" ", 2)
        if len(parts) != 3:
            continue
        entry_hex, name, b64 = parts
        try:
            addr = int(entry_hex, 16)
            code = base64.b64decode(b64).decode("utf-8", "replace")
        except (ValueError, UnicodeError):
            continue
        out[addr] = (name, code)
    return out


def decompile_all(path: str) -> dict[int, tuple[str, str]] | None:
    """Decompile every function in ``path`` with Ghidra headless.

    Returns ``{entry_addr: (name, pseudocode)}`` or None when Ghidra is unavailable, times
    out, or produces nothing. Target binaries are UNTRUSTED but Ghidra only *parses* them
    statically (it never executes them), the path is passed as a fixed argv argument (no
    shell), and the run is bounded by a hard timeout.
    """
    headless = find_headless()
    if headless is None:
        return None

    script = Path(__file__).with_name("ghidra_decompile.java")
    with tempfile.TemporaryDirectory(prefix="binexplain-ghidra-") as proj:
        argv = [
            headless, proj, "bxproj",
            "-import", path,
            "-scriptPath", str(script.parent),
            "-postScript", script.name,
            "-deleteProject",
            "-analysisTimeoutPerFile", str(_HEADLESS_TIMEOUT),
        ]
        try:
            proc = subprocess.run(  # noqa: S603 - fixed argv, no shell, static parse only
                argv,
                capture_output=True,
                timeout=_HEADLESS_TIMEOUT + 30,
                check=False,
                text=True,
            )
        except (subprocess.SubprocessError, OSError):
            return None
    parsed = _parse(proc.stdout or "")
    return parsed or None
