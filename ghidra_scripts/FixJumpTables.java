// Fixes "Could not recover jumptable ... Too many branches". Works on the functions in the selection, or on the
// whole program. "Preview" only lists what would change.
//@category Analysis

import java.io.PrintWriter;
import java.util.*;

import ghidra.app.script.GhidraScript;
import jtfix.JumpFixer;

public class FixJumpTables extends GhidraScript {

	@Override
	protected void run() throws Exception {
		JumpFixer.Settings cfg = new JumpFixer.Settings();
		cfg.dryRun = askChoice("Fix jump tables", "Mode", List.of("Preview", "Apply"), "Preview").equals("Preview");
		JumpFixer fixer = new JumpFixer(currentProgram, cfg, monitor, new PrintWriter(writer, true), new HashSet<>());
		fixer.run(currentSelection != null && !currentSelection.isEmpty() ? currentSelection
				: currentProgram.getMemory());
		println((cfg.dryRun ? "Preview: " : "") + fixer.stats);
	}
}
