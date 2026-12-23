// Runs the fixer without a dialog. args: report:<file>
import java.io.PrintWriter;
import java.util.*;
import ghidra.app.script.GhidraScript;
import jtfix.JumpFixer;
public class JtFix extends GhidraScript {
	public void run() throws Exception {
		JumpFixer.Settings cfg = new JumpFixer.Settings();
		PrintWriter w = null;
		for (String a : getScriptArgs()) if (a.startsWith("report:")) w = new PrintWriter(a.substring(7), "UTF-8");
		long t = System.nanoTime();
		JumpFixer f = new JumpFixer(currentProgram, cfg, monitor, w, new HashSet<>());
		f.run(currentProgram.getMemory());
		w.close();
		println("JtFix " + currentProgram.getName() + ": " + f.stats + " in " + (System.nanoTime() - t) / 1000000000 + "s");
	}
}
