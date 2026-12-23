import ghidra.app.cmd.function.CreateFunctionCmd; import ghidra.app.script.GhidraScript; import ghidra.program.model.address.*; import ghidra.program.model.listing.*;
public class JtBody extends GhidraScript {
	public void run() throws Exception {
		Function f = getFunctionAt(toAddr(getScriptArgs()[0])); AddressSetView now = f.getBody(), should = CreateFunctionCmd.getFunctionBody(currentProgram, f.getEntryPoint(), monitor);
		println("BODY now " + now); println("BODY should " + should);
		for (java.util.Iterator<Function> it = currentProgram.getFunctionManager().getFunctionsOverlapping(should); it.hasNext();) { Function g = it.next(); println("BODY overlaps " + g + " " + g.getEntryPoint() + " " + g.getBody()); }
		println("BODY fix " + CreateFunctionCmd.fixupFunctionBody(currentProgram, f, monitor) + " " + f.getBody());
	}
}
