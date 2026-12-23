// Lists for every computed jump how many targets it has. args: out:<file>
import java.io.*; import java.util.*;
import ghidra.app.decompiler.*; import ghidra.app.script.GhidraScript; import ghidra.program.model.listing.*; import ghidra.program.model.symbol.*;
public class JtSwitches extends GhidraScript {
	public void run() throws Exception {
		DecompInterface d = new DecompInterface(); d.setOptions(new DecompileOptions()); d.openProgram(currentProgram);
		try (PrintWriter w = new PrintWriter(getScriptArgs()[0].substring(4), "UTF-8")) {
			Set<Function> done = new HashSet<>();
			for (Instruction i : currentProgram.getListing().getInstructions(true)) {
				if (!i.getMnemonicString().equals("JMP") || !(i.getFlowType().isComputed() || i.getFlowOverride() != FlowOverride.NONE)) continue;
				Function f = getFunctionContaining(i.getAddress()); if (f == null || f.isThunk()) continue;
				Set<Object> to = new HashSet<>(); int inBody = 0;
				for (Reference r : i.getReferencesFrom()) if (r.getReferenceType().isJump() && to.add(r.getToAddress()) && f.getBody().contains(r.getToAddress())) inBody++;
				w.println(i.getAddress() + "\t" + f.getName() + "\t" + f.getEntryPoint() + "\t" + i + "\t" + i.getFlowOverride() + "\t" + to.size() + "\t" + inBody);
				if (done.add(f) && to.size() < 2000) {
					String c = d.decompileFunction(f, 60, monitor).getDecompiledFunction().getC();
					w.println("  #cases " + f.getName() + " " + (c.split("case ").length - 1) + " open=" + c.contains("Too many branches") + " bad=" + c.contains("halt_baddata"));
				}
			}
		}
	}
}
