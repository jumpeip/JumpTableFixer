// After the fixer: C lines around jumps that are still open. args: address...
import ghidra.app.decompiler.*; import ghidra.app.script.GhidraScript; import ghidra.program.model.pcode.*; import java.util.*;
public class JtMissed extends GhidraScript {
	public void run() throws Exception {
		DecompInterface d = new DecompInterface(); d.setOptions(new DecompileOptions()); d.openProgram(currentProgram);
		try (java.io.PrintWriter w = new java.io.PrintWriter("missed.txt")) {
			for (String a : getScriptArgs()) {
				DecompileResults r = d.decompileFunction(getFunctionContaining(toAddr(a)), 60, monitor); String[] c = r.getDecompiledFunction().getC().split("\n");
				w.println("==== " + a + " flow " + getInstructionAt(toAddr(a)).getFlowOverride() + " body " + getFunctionContaining(toAddr(a)).getBody());
				for (int i = 0; i < c.length; i++) if (c[i].contains("jumptable") || c[i].contains("UNREC") || c[i].contains("indirect jump")) w.println(i + ": " + c[i]);
				for (Iterator<PcodeOpAST> it = r.getHighFunction().getPcodeOps(); it.hasNext();) { PcodeOp o = it.next(); if (o.getSeqnum().getTarget().toString().endsWith(a.replaceFirst("^0*", ""))) w.println("   " + o); }
			}
		}
	}
}
