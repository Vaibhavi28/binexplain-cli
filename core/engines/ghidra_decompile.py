"""Ghidra headless post-script: decompile every function, emit a parseable dump.

This file is NOT imported by the CLI. It is handed to Ghidra's ``analyzeHeadless`` via
``-postScript`` (Ghidra's Jython runs it), so it must stay valid under Ghidra's embedded
Python 2.7 interpreter — keep it dependency-free and 2/3-compatible.

For each function it prints one record to stdout, delimited so :mod:`core.engines.ghidra`
can recover it from the noisy headless log:

    <<<BXFUNC>>> <entry-hex> <name> <base64(pseudocode)>

Base64 keeps multi-line C on a single log line (headless interleaves other output), and
sidesteps any locale/encoding surprises in the decompiled text.
"""

import base64

from ghidra.app.decompiler import DecompInterface  # type: ignore  # noqa: F401 (Ghidra env)
from ghidra.util.task import ConsoleTaskMonitor  # type: ignore

# Must match core.engines.ghidra.MARKER (that module parses what this one prints). This
# file runs ONLY under Ghidra's Jython, so it cannot import the constant from there.
MARKER = "<<<BXFUNC>>>"


def _run():
    program = getCurrentProgram()  # noqa: F821 - injected by Ghidra
    iface = DecompInterface()
    iface.openProgram(program)
    monitor = ConsoleTaskMonitor()
    fm = program.getFunctionManager()
    for func in fm.getFunctions(True):
        try:
            res = iface.decompileFunction(func, 30, monitor)
            if res is None or not res.decompileCompleted():
                continue
            code = res.getDecompiledFunction().getC()
        except Exception:
            continue
        if not code:
            continue
        entry = func.getEntryPoint().getOffset()
        b64 = base64.b64encode(code.encode("utf-8", "replace")).decode("ascii")
        print("%s %x %s %s" % (MARKER, entry, func.getName(), b64))


_run()
