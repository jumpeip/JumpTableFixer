// Switches the analyzer. args: fixer:true|false
import ghidra.app.script.GhidraScript;
public class JtOptions extends GhidraScript {
	public void run() throws Exception {
		for (String a : getScriptArgs()) if (a.startsWith("fixer:")) setAnalysisOption(currentProgram, "Jump Table Fixer", a.substring(6));
	}
}
