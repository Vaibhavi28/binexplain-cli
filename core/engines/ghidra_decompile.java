// Ghidra headless post-script: decompile every function, emit a parseable dump.
//
// This file is NOT compiled or imported by the CLI. It is handed to Ghidra's
// analyzeHeadless via -postScript; Ghidra compiles and runs it in-process as a
// GhidraScript. Ghidra 12.x dropped the embedded Jython interpreter, so a Python
// post-script now needs the heavyweight PyGhidra/Jep bridge; a Java GhidraScript
// needs nothing beyond the JDK that Ghidra already requires, so it is the robust,
// dependency-free choice (CLAUDE.md principle 1: wrap the engine, add no new stack).
//
// For each function it prints one record to stdout, delimited so core.engines.ghidra
// can recover it from the noisy headless log:
//
//     <<<BXFUNC>>> <entry-hex> <name> <base64(pseudocode)>
//
// Base64 keeps multi-line C on a single log line (headless interleaves other output)
// and sidesteps locale/encoding surprises in the decompiled text. We print via
// System.out (not GhidraScript.println) so the line is emitted verbatim, without the
// "name.java> ... (GhidraScript)" framing the script logger would wrap around it --
// that framing would otherwise corrupt the trailing base64 field.
//
// The class name MUST match the file name (ghidra_decompile) or Ghidra refuses it.

import java.util.Base64;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.util.task.ConsoleTaskMonitor;

public class ghidra_decompile extends GhidraScript {

    // Must match core.engines.ghidra.MARKER (that module parses what this one prints).
    private static final String MARKER = "<<<BXFUNC>>>";

    // Per-function decompile budget, seconds. The whole run is additionally bounded by a
    // hard subprocess timeout on the Python side (principle 5).
    private static final int DECOMPILE_TIMEOUT = 30;

    @Override
    public void run() throws Exception {
        DecompInterface iface = new DecompInterface();
        iface.openProgram(currentProgram);
        ConsoleTaskMonitor monitor = new ConsoleTaskMonitor();
        FunctionManager fm = currentProgram.getFunctionManager();
        for (Function func : fm.getFunctions(true)) {
            String code;
            try {
                DecompileResults res = iface.decompileFunction(func, DECOMPILE_TIMEOUT, monitor);
                if (res == null || !res.decompileCompleted()) {
                    continue;
                }
                code = res.getDecompiledFunction().getC();
            } catch (Exception e) {
                continue;
            }
            if (code == null || code.isEmpty()) {
                continue;
            }
            long entry = func.getEntryPoint().getOffset();
            String b64 = Base64.getEncoder().encodeToString(code.getBytes("UTF-8"));
            System.out.println(String.format("%s %x %s %s", MARKER, entry, func.getName(), b64));
        }
    }
}
