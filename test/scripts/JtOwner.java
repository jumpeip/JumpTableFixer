// Which functions hold these addresses? args: address...
import ghidra.app.script.GhidraScript; import ghidra.program.model.listing.*; import ghidra.program.model.symbol.*;
public class JtOwner extends GhidraScript {
	public void run() throws Exception {
		for (String a : getScriptArgs()) { Function f = getFunctionContaining(toAddr(a)); String refs = "";
			if (f != null) for (Reference r : getReferencesTo(f.getEntryPoint())) refs += " " + r.getFromAddress() + ":" + r.getReferenceType();
			println("OWNER " + a + " " + f + " " + (f == null ? "" : f.getEntryPoint() + " " + f.getBody() + " " + f.getSymbol().getSource() + refs) + " before: " + currentProgram.getFunctionManager().getFunctions(toAddr(a), false).next()); }
	}
}
