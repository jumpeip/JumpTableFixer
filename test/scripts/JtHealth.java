// Decompiles every function and counts signs of damage; lists what the extension bookmarked. args: <file>
import java.io.*;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import ghidra.app.decompiler.*;
import ghidra.app.decompiler.parallel.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.util.task.TaskMonitor;
public class JtHealth extends GhidraScript {
	static final String[] SIGNS = { "halt_baddata", "Bad instruction", "Control flow encountered", "Unable to track spacebase",
		"Too many branches", "Could not emulate", "overlaps instruction", "Type propagation" };
	public void run() throws Exception {
		Map<String, String> bad = new ConcurrentHashMap<>();
		List<Function> fs = new ArrayList<>();
		for (Function f : currentProgram.getFunctionManager().getFunctionsNoStubs(true)) if (!f.isThunk()) fs.add(f);
		DecompilerCallback<Void> cb = new DecompilerCallback<>(currentProgram, d -> {
			d.toggleCCode(true);
			DecompileOptions o = new DecompileOptions();        // as in the GUI: without them some switches are not recovered
			o.grabFromProgram(currentProgram);
			d.setOptions(o);
		}) {
			public Void process(DecompileResults r, TaskMonitor m) {
				String s = "";
				if (r.getDecompiledFunction() == null) s = " FAILED";
				else {
					String c = r.getDecompiledFunction().getC().replaceAll("\\s+", " ");
					for (String x : SIGNS) if (c.contains(x)) s += " " + x.replace(' ', '_');
				}
				if (!s.isEmpty()) bad.put(r.getFunction().getEntryPoint().toString(), s);
				return null;
			}
		};
		cb.setTimeout(30);
		try { ParallelDecompiler.decompileFunctions(cb, fs, monitor); } finally { cb.dispose(); }
		Map<String, Integer> n = new TreeMap<>();
		for (String s : bad.values()) for (String x : s.trim().split(" ")) n.merge(x, 1, Integer::sum);
		try (PrintWriter w = new PrintWriter(getScriptArgs()[0], "UTF-8")) {
			w.println("#\tfunctions=" + fs.size() + "\tinstructions=" + currentProgram.getListing().getNumInstructions() + "\t" + n);
			new TreeMap<>(bad).forEach((k, v) -> w.println("SIGN\t" + k + "\t" + v));
			for (Iterator<Bookmark> it = currentProgram.getBookmarkManager().getBookmarksIterator("Analysis"); it.hasNext();) {
				Bookmark b = it.next();
				if (b.getCategory().equals("Jump Table Fixer")) w.println("MARK\t" + b.getAddress() + "\t" + b.getComment());
			}
		}
		println("JtHealth " + currentProgram.getName() + " functions=" + fs.size() + " " + n);
	}
}
