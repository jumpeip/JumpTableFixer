// Sets an override by hand and shows the result. args: jump target [jump target ...]
import java.util.*;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.JumpTable;
import ghidra.program.model.symbol.*;
public class JtTry extends GhidraScript {
	public void run() throws Exception {
		String[] a = getScriptArgs(); StringBuilder b = new StringBuilder(); Function f = getFunctionContaining(toAddr(a[0]));
		for (Instruction i : currentProgram.getListing().getInstructions(f.getBody(), true)) b.append(i.getAddress() + " " + i + "\n");
		DecompInterface d = new DecompInterface(); d.setOptions(new DecompileOptions()); d.openProgram(currentProgram);
		b.append(d.decompileFunction(f, 60, monitor).getDecompiledFunction().getC());
		for (int k = 0; k + 1 < a.length; k += 2) {
			Address j = toAddr(a[k]), t = toAddr(a[k + 1]);
			currentProgram.getReferenceManager().addMemoryReference(j, t, RefType.COMPUTED_JUMP, SourceType.ANALYSIS, -1);
			new JumpTable(j, new ArrayList<>(List.of(t)), true, 0).writeOverride(f);
			b.append("\n---- body fixed: " + CreateFunctionCmd.fixupFunctionBody(currentProgram, f, monitor) + " " + f.getBody() + "\n");
			b.append(d.decompileFunction(f, 60, monitor).getDecompiledFunction().getC());
		}
		try (java.io.PrintWriter w = new java.io.PrintWriter("try.txt")) { w.print(b); }
	}
}
