// Lists every indirect jump the decompiler gave up on. args: out:<file>
import java.io.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import ghidra.app.decompiler.*;
import ghidra.app.decompiler.parallel.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import ghidra.util.task.TaskMonitor;
public class JtSurvey extends GhidraScript {
	public void run() throws Exception {
		String out = null;
		for (String a : getScriptArgs()) if (a.startsWith("out:")) out = a.substring(4);
		int jumps = 0, withRefs = 0;
		Map<Address, Function> fs = new TreeMap<>();
		for (Instruction i : currentProgram.getListing().getInstructions(true)) {
			if (!i.getFlowType().isJump() || !i.getFlowType().isComputed()) continue;
			jumps++;
			Function f = getFunctionContaining(i.getAddress());
			if (f == null || f.isThunk()) continue;
			if (i.getReferencesFrom().length > 1) withRefs++;
			fs.put(f.getEntryPoint(), f);
		}
		List<String> lines = Collections.synchronizedList(new ArrayList<>());
		DecompilerCallback<Void> cb = new DecompilerCallback<>(currentProgram, d -> {
			d.toggleCCode(true);
			DecompileOptions o = new DecompileOptions();        // as in the GUI: without them some switches are not recovered
			o.grabFromProgram(currentProgram);
			d.setOptions(o);
		}) {
			public Void process(DecompileResults r, TaskMonitor m) {
				HighFunction h = r.getHighFunction();
				if (h == null) { lines.add("FAIL\t" + r.getFunction().getEntryPoint() + "\t" + r.getErrorMessage()); return null; }
				String c = r.getDecompiledFunction() == null ? "" : r.getDecompiledFunction().getC();
				for (Iterator<PcodeOpAST> it = h.getPcodeOps(); it.hasNext();) {
					PcodeOp op = it.next();
					boolean known = op.getOpcode() == PcodeOp.CALL;       // jump to an import: right code, but the warning stays
					if (op.getOpcode() != PcodeOp.CALLIND && !known) continue;
					Address a = op.getSeqnum().getTarget();
					Instruction i = currentProgram.getListing().getInstructionAt(a);
					if (i == null || !i.getFlowType().isJump() || known && !i.getFlowType().isComputed()) continue;
					StringBuilder ctx = new StringBuilder();
					Instruction p = i;
					for (int k = 0; k < 9 && p != null; k++) { ctx.insert(0, p + " ; "); p = p.getPrevious(); }
					lines.add((known ? "IMPORT\t" : "JMP\t") + a + "\t" + r.getFunction().getName() + "\t" + c.contains("Too many branches") + "\t" + ctx);
				}
				return null;
			}
		};
		cb.setTimeout(30);
		try { ParallelDecompiler.decompileFunctions(cb, new ArrayList<>(fs.values()), monitor); } finally { cb.dispose(); }
		Collections.sort(lines);
		try (PrintWriter w = new PrintWriter(out, "UTF-8")) {
			w.println("#\t" + currentProgram.getName() + "\tjumps=" + jumps + "\trefs=" + withRefs + "\tfuncs=" + fs.size() + "\tunrecovered=" + lines.size());
			lines.forEach(w::println);
		}
		println("JtSurvey " + currentProgram.getName() + " unrecovered=" + lines.size() + " of " + jumps);
	}
}
