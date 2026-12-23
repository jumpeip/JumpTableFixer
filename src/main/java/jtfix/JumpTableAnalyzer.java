package jtfix;

import java.util.*;

import ghidra.app.services.*;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Runs {@link JumpFixer} once functions exist, before the analyzers that decompile for types. */
public class JumpTableAnalyzer extends AbstractAnalyzer {

	static final String NAME = "Jump Table Fixer";
	private static final String DESCRIPTION =
		"Handles the jumps behind \"Could not recover jumptable ... Too many branches\": reads jump tables whose size " +
			"the decompiler cannot tell, follows jumps to known addresses (Delphi finally blocks) and marks tail calls.";
	private static final String OPT_TABLES = "Recover jump tables";
	private static final String OPT_CONSTANTS = "Follow jumps to known addresses";
	private static final String OPT_TAIL = "Mark tail calls";
	private static final String OPT_REST = "Treat all other unrecovered jumps as calls";
	private static final String OPT_BOOKMARKS = "Set bookmarks";
	private static final String OPT_MAX = "Maximum entries per table";
	private static final String OPT_TIMEOUT = "Decompiler timeout (sec)";

	private final JumpFixer.Settings cfg = new JumpFixer.Settings();
	// Changes make auto-analysis call this again: do not try the same failures forever
	private final Map<Program, Set<Address>> givenUp = new WeakHashMap<>();

	public JumpTableAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.FUNCTION_ANALYZER);
		setPriority(AnalysisPriority.DATA_TYPE_PROPOGATION.before());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return program.getLanguage().supportsPcode();
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		JumpFixer fixer = new JumpFixer(program, cfg, monitor, null,
			givenUp.computeIfAbsent(program, p -> new HashSet<>()));
		fixer.run(set);
		if (fixer.stats.open > 0) Msg.info(this, NAME + ": " + fixer.stats);
		return true;
	}

	@Override
	public void analysisEnded(Program program) {
		givenUp.remove(program);
	}

	@Override
	public void registerOptions(Options o, Program program) {
		o.registerOption(OPT_TABLES, cfg.tables, null, "Read the entries of jump tables from memory.");
		o.registerOption(OPT_CONSTANTS, cfg.constants, null,
			"Continue at the target of jumps whose address is set in the same function, such as POP EAX; JMP EAX at the " +
				"end of a Delphi finally block.");
		o.registerOption(OPT_TAIL, cfg.tailCalls, null,
			"Set the flow override CALL_RETURN on indirect jumps that leave the function.");
		o.registerOption(OPT_REST, cfg.restAsCalls, null,
			"Also set CALL_RETURN on jumps that could not be explained. This only hides the warning.");
		o.registerOption(OPT_BOOKMARKS, cfg.bookmarks, null, "Bookmark every fixed and every remaining jump.");
		o.registerOption(OPT_MAX, cfg.maxEntries, null, "Longest table to read.");
		o.registerOption(OPT_TIMEOUT, cfg.timeout, null, "Time limit for one function.");
	}

	@Override
	public void optionsChanged(Options o, Program program) {
		cfg.tables = o.getBoolean(OPT_TABLES, cfg.tables);
		cfg.constants = o.getBoolean(OPT_CONSTANTS, cfg.constants);
		cfg.tailCalls = o.getBoolean(OPT_TAIL, cfg.tailCalls);
		cfg.restAsCalls = o.getBoolean(OPT_REST, cfg.restAsCalls);
		cfg.bookmarks = o.getBoolean(OPT_BOOKMARKS, cfg.bookmarks);
		cfg.maxEntries = Math.max(3, o.getInt(OPT_MAX, cfg.maxEntries));
		cfg.timeout = Math.max(1, o.getInt(OPT_TIMEOUT, cfg.timeout));
	}
}
