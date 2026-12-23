// Prints listing and decompilation of functions. args: address...
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import ghidra.app.cmd.function.CallDepthChangeInfo;
public class JtShow extends GhidraScript {
	public void run() throws Exception {
		DecompInterface d = new DecompInterface(); d.setOptions(new DecompileOptions()); d.openProgram(currentProgram);
		StringBuilder b = new StringBuilder();
		for (String a : getScriptArgs()) {
			Function f = getFunctionContaining(toAddr(a)); if (f == null) { b.append("no function " + a + "\n"); continue; }
			CallDepthChangeInfo cd = new CallDepthChangeInfo(f, monitor);
			b.append("\n#### " + f + " @" + f.getEntryPoint() + " body " + f.getBody() + "\n");
			for (Instruction i : currentProgram.getListing().getInstructions(new AddressSet(f.getEntryPoint(), f.getBody().getMaxAddress().add(16)), true))
				b.append(i.getAddress() + " [" + cd.getDepth(i.getAddress()) + "] " + (f.getBody().contains(i.getAddress()) ? "" : "(out) ") + i + "\n");
			b.append(d.decompileFunction(f, 60, monitor).getDecompiledFunction().getC());
		}
		try (java.io.PrintWriter w = new java.io.PrintWriter("show.txt")) { w.print(b); }
	}
}
