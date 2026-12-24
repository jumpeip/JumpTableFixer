package jtfix;

import java.io.PrintWriter;
import java.util.*;
import java.util.regex.*;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CallDepthChangeInfo;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.cmd.function.DecompilerSwitchAnalysisCmd;
import ghidra.app.decompiler.*;
import ghidra.app.decompiler.parallel.*;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

/**
 * Finds the indirect jumps the decompiler gives up on and tells it where they go. Every change is checked by
 * decompiling the function again and taken back if the jump is still open or the code got worse.
 */
public class JumpFixer {

	public static class Settings {
		public boolean tables = true, constants = true, tailCalls = true, bookmarks = true, dryRun;
		public boolean restAsCalls;
		public int maxEntries = 4096, timeout = 60, rounds = 24;
	}

	public static class Stats {
		public int functions, open, tables, constants, tailCalls, calls, reverted, unresolved, failed;

		@Override
		public String toString() {
			return open + " unrecovered jumps in " + functions + " functions: " + tables + " jump tables, " + constants +
				" known targets, " + tailCalls + " tail calls, " + (calls > 0 ? calls + " other calls, " : "") + reverted +
				" taken back, " + unresolved + " left" + (failed > 0 ? ", " + failed + " functions not decompiled" : "");
		}
	}

	private static final String CATEGORY = "Jump Table Fixer";
	private static final Pattern OPEN = Pattern.compile("Could not recover jumptable at 0x([0-9a-fA-F]+)");
	private static final Pattern BAD =
		Pattern.compile("halt_baddata|Bad instruction|Control flow encountered bad|overlaps instruction");

	public final Stats stats = new Stats();
	private final Program program;
	private final Settings cfg;
	private final TaskMonitor monitor;
	private final PrintWriter report;
	private final Set<Address> givenUp;
	private final Targets targets;
	private final Set<Address> bases = new HashSet<>();
	private final AddressSet taken = new AddressSet();
	private final Set<Address> detours = new HashSet<>();

	/** Result of decompiling one function. */
	private static class View {
		boolean ok, outside;                           // outside: open jumps that are not in the function body
		int bad;
		DecompileResults switches;                     // set if outside and there are recovered switches
		Set<Address> open = new HashSet<>();
		List<JumpInfo> jumps = new ArrayList<>();
		List<JumpTable.LoadTable> tables = new ArrayList<>();
	}

	/** One change to the program and how to take it back. */
	private static class Change {
		JumpInfo jump;
		String what;
		Runnable counted;
		Reference[] oldRefs;
		List<Reference> refs = new ArrayList<>();
		FlowOverride flow;                             // set if the flow override was changed
		boolean override;
		Instruction detour;                            // its fall-through was changed
		AddressSet code = new AddressSet(), data = new AddressSet();
	}

	public JumpFixer(Program program, Settings cfg, TaskMonitor monitor, PrintWriter report, Set<Address> givenUp) {
		this.program = program;
		this.cfg = cfg;
		this.monitor = monitor;
		this.report = report;
		this.givenUp = givenUp;
		this.targets = new Targets(program);
	}

	public void run(AddressSetView set) throws CancelledException {
		Map<Address, Function> todo = new TreeMap<>();
		FunctionManager fm = program.getFunctionManager();
		AddressSet where = new AddressSet(set);              // auto-analysis only passes the entry points
		for (Function f : fm.getFunctions(set, true)) where.add(f.getBody());
		for (Instruction i : program.getListing().getInstructions(where, true)) {
			monitor.checkCancelled();
			if (!isOpenJump(i)) continue;
			Function f = fm.getFunctionContaining(i.getAddress());
			if (f == null) {                                 // the decompiler may still get there
				FunctionIterator it = fm.getFunctions(i.getAddress(), false);
				f = it.hasNext() ? it.next() : null;
			}
			if (f != null && !f.isThunk() && f.getCallFixup() == null && !f.isInline()) todo.put(f.getEntryPoint(), f);
		}
		Set<Address> counted = new HashSet<>(), countedFunctions = new HashSet<>(), repaired = new HashSet<>();
		Map<Address, List<Change>> pending = new HashMap<>();
		Map<Address, Integer> badBefore = new HashMap<>();
		for (int round = 0; round <= cfg.rounds && !todo.isEmpty(); round++) {
			monitor.setMessage(CATEGORY + ": round " + (round + 1) + ", " + todo.size() + " functions");
			Map<Address, View> views = decompile(todo.values());
			for (View v : views.values()) {
				for (JumpTable.LoadTable l : v.tables) {
					if (l.getAddress() == null || l.getNum() <= 0) continue;
					bases.add(l.getAddress());
					taken.add(l.getAddress(), l.getAddress().add((long) l.getSize() * l.getNum() - 1));
				}
			}
			for (View v : views.values()) {
				for (JumpInfo j : v.jumps) {
					Address a = j.kind == JumpInfo.Kind.TABLE ? targets.entryAddress(j, 0) : null;
					if (a != null) bases.add(a);
				}
			}
			Map<Address, Function> next = new TreeMap<>();
			for (Function f : todo.values()) {
				monitor.checkCancelled();
				Address entry = f.getEntryPoint();
				View v = views.getOrDefault(entry, new View());
				List<Change> made = pending.remove(entry);
				if (made != null && !confirm(f, made, v, badBefore.get(entry))) {
					next.put(entry, f);                      // look again without those changes
					continue;
				}
				if (!v.ok) {
					if (countedFunctions.add(entry)) stats.failed++;
					continue;
				}
				if (v.outside && !cfg.dryRun && repaired.add(entry)) {
					// Often behind a switch the decompiler knows but nobody added to the listing
					if (v.switches != null) new DecompilerSwitchAnalysisCmd(v.switches).applyTo(program, monitor);
					CreateFunctionCmd.fixupFunctionBody(program, f, monitor);
					next.put(entry, f);
					continue;
				}
				List<Change> changes = new ArrayList<>();
				CallDepthChangeInfo depth = null;
				for (JumpInfo j : v.jumps) {
					if (counted.add(j.jump)) {
						stats.open++;
						if (countedFunctions.add(entry)) stats.functions++;
					}
					if (givenUp.contains(j.jump)) continue;
					if (depth == null) depth = new CallDepthChangeInfo(f, monitor);
					Change c = round < cfg.rounds ? resolve(j, depth.getDepth(j.jump)) : null;
					if (c == null) {
						giveUp(j, "target unknown");
					}
					else {
						changes.add(c);
					}
				}
				if (changes.isEmpty()) continue;
				if (cfg.dryRun) {
					changes.forEach(c -> confirmed(c));
					continue;
				}
				CreateFunctionCmd.fixupFunctionBody(program, f, monitor);
				pending.put(entry, changes);
				badBefore.put(entry, v.bad);
				next.put(entry, f);
			}
			todo = next;
		}
	}

	private static boolean isOpenJump(Instruction i) {
		FlowType t = i.getFlowType();
		return t.isJump() && t.isComputed() && i.getFlowOverride() == FlowOverride.NONE;
	}

	// ------------------------------------------------------------------ decompiling

	private Map<Address, View> decompile(Collection<Function> functions) throws CancelledException {
		Map<Address, View> out = Collections.synchronizedMap(new HashMap<>());
		DecompilerCallback<Void> cb = new DecompilerCallback<>(program, d -> {
			d.toggleCCode(true);
			d.toggleSyntaxTree(true);
			DecompileOptions o = new DecompileOptions();
			o.grabFromProgram(program);
			d.setOptions(o);
		}) {
			@Override
			public Void process(DecompileResults r, TaskMonitor m) {
				out.put(r.getFunction().getEntryPoint(), view(r));
				return null;
			}
		};
		cb.setTimeout(cfg.timeout);
		try {
			ParallelDecompiler.decompileFunctions(cb, functions, monitor);
		}
		catch (CancelledException e) {
			throw e;
		}
		catch (Exception e) {
			monitor.checkCancelled();
			throw new RuntimeException(e);
		}
		finally {
			cb.dispose();
		}
		return out;
	}

	private View view(DecompileResults r) {
		View v = new View();
		HighFunction h = r.getHighFunction();
		if (h == null || r.getDecompiledFunction() == null) return v;
		v.ok = true;
		// Comments in deeply nested code are wrapped
		String c = r.getDecompiledFunction().getC().replaceAll("\\s+", " ");
		for (Matcher m = BAD.matcher(c); m.find();) v.bad++;
		for (Matcher m = OPEN.matcher(c); m.find();) {
			v.open.add(r.getFunction().getEntryPoint().getNewAddress(Long.parseUnsignedLong(m.group(1), 16)));
		}
		for (JumpTable t : h.getJumpTables()) {
			if (t.isEmpty()) continue;
			for (JumpTable.LoadTable l : t.getLoadTables()) v.tables.add(l);
		}
		Set<Address> seen = new HashSet<>();
		for (Iterator<PcodeOpAST> it = h.getPcodeOps(); it.hasNext();) {
			PcodeOp op = it.next();
			Address a = op.getSeqnum().getTarget();
			if (op.getOpcode() != PcodeOp.CALLIND && op.getOpcode() != PcodeOp.CALL) continue;
			if (!v.open.contains(a) || !seen.add(a)) continue;
			if (r.getFunction().getBody().contains(a)) v.jumps.add(new JumpInfo(r.getFunction(), op));
			else if (program.getFunctionManager().getFunctionContaining(a) == null) v.outside = true;
		}
		if (v.outside && h.getJumpTables().length > 0) v.switches = r;
		return v;
	}

	// ------------------------------------------------------------------ deciding

	private Change resolve(JumpInfo j, int depth) {
		switch (j.kind) {
			case CONSTANTS:
				if (!cfg.constants) return null;
				List<Address> to = new ArrayList<>();
				boolean function = false;
				for (long k : j.constants) {
					Address a = targets.address(j, k);
					function |= a != null && targets.isFunction(a);
					if (!targets.isCode(j, a)) a = null;
					to.add(a);
				}
				if (function && to.size() == 1) return call(j, "jump to a function", () -> stats.tailCalls++);
				if (to.contains(null)) return null;
				if (detours.contains(j.jump)) return detour(j, to.get(0));
				return jump(j, to, "known target" + (to.size() > 1 ? "s" : ""), () -> stats.constants++);
			case TABLE:
				if (cfg.tables && !targets.isFunctionTable(j)) {
					Targets.Table t = targets.read(j, bases, taken, cfg.maxEntries);
					if (t != null && !targets.leadsAway(j, t)) {
						Change c = jump(j, t.entries(), "jump table at " + targets.entryAddress(j, t.first()) + ", " +
							t.entries().size() + " entries" + (t.exact() ? "" : " (size from its contents)"),
							() -> stats.tables++);
						if (!cfg.dryRun) markTable(c, t);
						return c;
					}
				}
				break;
			case POINTER:
				if (cfg.tailCalls) return call(j, "jump through a fixed pointer", () -> stats.tailCalls++);
				break;
			default:
		}
		// The return address of this function is on top of the stack: the callee returns to our caller
		if (cfg.tailCalls && depth == 0) return call(j, "tail call", () -> stats.tailCalls++);
		if (cfg.restAsCalls) return call(j, "treated as call", () -> stats.calls++);
		return null;
	}

	// ------------------------------------------------------------------ changing

	private Change change(JumpInfo j, String what, Runnable counted) {
		Change c = new Change();
		c.jump = j;
		c.what = what;
		c.counted = counted;
		return c;
	}

	private Change call(JumpInfo j, String what, Runnable counted) {
		Change c = change(j, what, counted);
		if (cfg.dryRun) return c;
		Instruction i = program.getListing().getInstructionAt(j.jump);
		c.flow = i.getFlowOverride();
		i.setFlowOverride(FlowOverride.CALL_RETURN);
		return c;
	}

	private Change jump(JumpInfo j, List<Address> all, String what, Runnable counted) {
		LinkedHashSet<Address> to = new LinkedHashSet<>(all);
		Change c = change(j, what + (to.size() == 1 ? " " + all.get(0) : ""), counted);
		if (cfg.dryRun) return c;
		ReferenceManager rm = program.getReferenceManager();
		Instruction i = program.getListing().getInstructionAt(j.jump);
		c.oldRefs = rm.getReferencesFrom(j.jump);
		Set<Address> have = new HashSet<>();
		for (Reference r : c.oldRefs) if (r.getReferenceType().isJump()) have.add(r.getToAddress());
		AddressSet fresh = new AddressSet();
		for (Address a : to) {
			if (have.add(a)) {
				c.refs.add(rm.addMemoryReference(j.jump, a, RefType.COMPUTED_JUMP, SourceType.ANALYSIS, Reference.MNEMONIC));
			}
			if (program.getListing().getInstructionAt(a) == null) fresh.add(a);
		}
		if (!fresh.isEmpty()) {
			copyContext(i, fresh);
			DisassembleCommand cmd = new DisassembleCommand(fresh, null, true);
			cmd.applyTo(program, monitor);
			if (cmd.getDisassembledAddressSet() != null) c.code.add(cmd.getDisassembledAddressSet());
		}
		try {
			new JumpTable(j.jump, new ArrayList<>(to), true, 0).writeOverride(j.function);
			c.override = true;
		}
		catch (InvalidInputException e) {
			c.what += " (" + e.getMessage() + ")";
		}
		return c;
	}

	/**
	 * Lets the instruction in front of the jump continue at the target. The decompiler deletes an override with a
	 * single target once it is applied, so the jump is open again if it has to restart the function.
	 */
	private Change detour(JumpInfo j, Address to) {
		Listing l = program.getListing();
		Instruction before = l.getInstructionBefore(j.jump);
		if (before == null || !j.jump.equals(before.getFallThrough()) || before.isFallThroughOverridden() ||
			program.getReferenceManager().hasReferencesTo(j.jump) || !j.function.getBody().contains(before.getAddress())) return null;
		Change c = change(j, "known target " + to + " (as fall-through of " + before.getAddress() + ")", () -> stats.constants++);
		c.detour = before;
		if (l.getInstructionAt(to) == null) {
			AddressSet fresh = new AddressSet(to);
			copyContext(before, fresh);
			DisassembleCommand cmd = new DisassembleCommand(fresh, null, true);
			cmd.applyTo(program, monitor);
			if (cmd.getDisassembledAddressSet() != null) c.code.add(cmd.getDisassembledAddressSet());
		}
		before.setFallThrough(to);
		return c;
	}

	/** Modes such as ARM Thumb continue at the target. */
	private void copyContext(Instruction from, AddressSetView to) {
		ProgramContext pc = program.getProgramContext();
		if (pc.getBaseContextRegister() == null) return;
		var v = pc.getRegisterValue(pc.getBaseContextRegister(), from.getAddress());
		v = v == null ? null : pc.getFlowValue(v);
		if (v == null || !v.hasAnyValue()) return;
		for (Address a : to.getAddresses(true)) {
			try {
				pc.setRegisterValue(a, a, v);
			}
			catch (ContextChangeException e) {
				// already code
			}
		}
	}

	/** Keeps the table from being disassembled and shows where its entries point. */
	private void markTable(Change c, Targets.Table t) {
		JumpInfo j = c.jump;
		if (j.stride != j.entrySize) return;
		boolean pointers = j.targetBase == 0 && j.targetScale == 1 && j.entrySize == program.getDefaultPointerSize();
		DataType type = pointers ? PointerDataType.dataType
				: j.signed ? AbstractIntegerDataType.getSignedDataType(j.entrySize, program.getDataTypeManager())
						: AbstractIntegerDataType.getUnsignedDataType(j.entrySize, program.getDataTypeManager());
		Listing l = program.getListing();
		for (int i = 0; i < t.entries().size(); i++) {
			Address a = targets.entryAddress(j, t.first() + i), end = a.add(j.entrySize - 1);
			if (!l.isUndefined(a, end)) continue;
			try {
				l.createData(a, type);
				c.data.add(a, end);
			}
			catch (CodeUnitInsertionException e) {
				return;
			}
		}
	}

	// ------------------------------------------------------------------ checking

	private boolean confirm(Function f, List<Change> made, View v, int badBefore) throws CancelledException {
		boolean worse = !v.ok || v.bad > badBefore;
		boolean fine = true;
		for (Change c : made) {
			if (!worse && !v.open.contains(c.jump.jump)) {
				confirmed(c);
				continue;
			}
			revert(c);
			fine = false;
			if (!worse && c.override && c.jump.kind == JumpInfo.Kind.CONSTANTS && c.jump.constants.size() == 1 &&
				detours.add(c.jump.jump)) continue;
			stats.reverted++;
			giveUp(c.jump, c.what + " did not work: " +
				(!v.ok ? "decompiler failed" : worse ? "leads to bad code" : "jump still open"));
		}
		if (!fine) CreateFunctionCmd.fixupFunctionBody(program, f, monitor);
		return fine;
	}

	private void confirmed(Change c) {
		c.counted.run();
		say("FIXED", c.jump, c.what);
	}

	private void revert(Change c) {
		Address a = c.jump.jump;
		Listing l = program.getListing();
		if (c.detour != null) c.detour.clearFallThroughOverride();
		if (c.flow != null) l.getInstructionAt(a).setFlowOverride(c.flow);
		if (c.override) {
			SymbolTable st = program.getSymbolTable();
			Namespace space = HighFunction.findOverrideSpace(c.jump.function);
			space = space == null ? null : HighFunction.findNamespace(st, space, "jmp_" + a);
			if (space != null) {
				List<Symbol> all = new ArrayList<>();
				st.getSymbols(space).forEach(all::add);
				all.forEach(Symbol::delete);
				space.getSymbol().delete();
			}
		}
		c.refs.forEach(program.getReferenceManager()::delete);
		for (AddressRange r : c.code) l.clearCodeUnits(r.getMinAddress(), r.getMaxAddress(), false);
		for (AddressRange r : c.data) l.clearCodeUnits(r.getMinAddress(), r.getMaxAddress(), false);
	}

	private void giveUp(JumpInfo j, String why) {
		if (!givenUp.add(j.jump)) return;
		stats.unresolved++;
		say("LEFT", j, why);
	}

	private void say(String tag, JumpInfo j, String text) {
		if (report != null) report.println(tag + "\t" + j.jump + "\t" + j.function.getName(true) + "\t" + text);
		if (cfg.bookmarks && !cfg.dryRun) {
			program.getBookmarkManager().setBookmark(j.jump, BookmarkType.ANALYSIS, CATEGORY,
				(tag.equals("LEFT") ? "Unrecovered jump: " : "") + text);
		}
	}
}
