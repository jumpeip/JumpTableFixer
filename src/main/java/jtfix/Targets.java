package jtfix;

import java.util.*;

import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.PseudoInstruction;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.*;

/** Reads jump tables from memory and decides which addresses can be jump targets. */
final class Targets {

	/** Entries of a table, in index order; the first one belongs to index {@code first}. */
	record Table(long first, List<Address> entries, boolean exact) {
	}

	private final Program program;
	private final Memory memory;
	private final PseudoDisassembler decoder;

	Targets(Program program) {
		this.program = program;
		this.memory = program.getMemory();
		this.decoder = new PseudoDisassembler(program);
	}

	Address address(JumpInfo j, long offset) {
		AddressSpace s = j.jump.getAddressSpace();
		if (s.getSize() < 64) offset &= (1L << s.getSize()) - 1;
		try {
			return s.getAddress(offset);
		}
		catch (AddressOutOfBoundsException e) {
			return null;
		}
	}

	Address entryAddress(JumpInfo j, long index) {
		return address(j, j.tableBase + j.stride * index);
	}

	private Address entry(JumpInfo j, long index) {
		Address a = entryAddress(j, index);
		if (a == null) return null;
		byte[] b = new byte[j.entrySize];
		try {
			if (memory.getBytes(a, b) != b.length) return null;
		}
		catch (MemoryAccessException e) {
			return null;
		}
		long v = 0;
		boolean big = memory.isBigEndian();
		for (int i = 0; i < b.length; i++) v = v << 8 | b[big ? i : b.length - 1 - i] & 0xff;
		if (j.signed) {
			int shift = 64 - 8 * b.length;
			v = v << shift >> shift;
		}
		return address(j, j.targetBase + j.targetScale * v);
	}

	boolean isFunction(Address a) {
		return program.getFunctionManager().getFunctionAt(a) != null;
	}

	/** Can the jump go to a, seen as code of the same function? */
	boolean isCode(JumpInfo j, Address a) {
		if (a == null || a.getOffset() == 0 || a.equals(j.jump)) return false;
		MemoryBlock m = memory.getBlock(a);
		if (m == null || !m.isInitialized() || !m.equals(memory.getBlock(j.jump)) && !m.isExecute()) return false;
		if (a.getOffset() % program.getLanguage().getInstructionAlignment() != 0) return false;
		Function owner = program.getFunctionManager().getFunctionContaining(a);
		if (owner != null && !owner.equals(j.function)) return false;
		Listing l = program.getListing();
		Instruction i = l.getInstructionContaining(a);
		if (i != null) return i.getMinAddress().equals(a);
		if (l.getDefinedDataContaining(a) != null) return false;
		return decodes(a);
	}

	private boolean decodes(Address a) {
		try {
			byte[] b = new byte[2];
			if (memory.getBytes(a, b) == 2 && b[0] == 0 && b[1] == 0) return false;
			for (int n = 0; n < 5; n++) {
				PseudoInstruction i = decoder.disassemble(a);
				if (i == null) return false;
				if (!i.hasFallthrough()) return true;
				a = i.getFallThrough();
				if (a == null || program.getListing().getInstructionAt(a) != null) return true;
			}
			return true;
		}
		catch (Exception e) {
			return false;
		}
	}

	/**
	 * @param bases start addresses of all known tables: one table ends where the next one starts
	 * @param taken memory of tables whose size is known
	 * @return the table, or null if there is none
	 */
	Table read(JumpInfo j, Set<Address> bases, AddressSetView taken, int max) {
		if (j.bounded() && j.hi - j.lo < max) {
			List<Address> all = new ArrayList<>();
			for (long i = j.lo; i <= j.hi; i++) {
				Address t = entry(j, i);
				if (!isCode(j, t)) break;
				all.add(t);
			}
			if (all.size() == j.hi - j.lo + 1) return new Table(j.lo, all, true);
		}
		long from = j.lo > 0 && j.lo < max ? j.lo : 0;
		List<Address> up = new ArrayList<>();
		for (long i = from; i < from + max && (j.hi == Long.MAX_VALUE || i <= j.hi); i++) {
			if (i > from && startsOther(j, i, bases, taken)) break;
			Address t = entry(j, i);
			if (!isCode(j, t)) break;
			up.add(t);
		}
		long first = from;
		if (up.size() < 2 && j.lo < 0) {                       // index counts up to zero
			LinkedList<Address> down = new LinkedList<>(up);
			long i = -1;
			for (; i > -max && i >= j.lo; i--) {
				Address a = entryAddress(j, i);
				if (a == null || taken.contains(a)) break;
				Address t = entry(j, i);
				if (!isCode(j, t)) break;
				down.addFirst(t);
				if (startsOther(j, i, bases, taken)) {
					i--;
					break;
				}
			}
			first = i + 1;
			up = down;
		}
		if (up.size() < 3 || new HashSet<>(up).size() < 2) return null;
		return new Table(first, up, false);
	}

	private boolean startsOther(JumpInfo j, long index, Set<Address> bases, AddressSetView taken) {
		Address a = entryAddress(j, index);
		if (a == null || bases.contains(a) || taken.contains(a)) return true;
		for (Reference r : program.getReferenceManager().getReferencesTo(a)) {
			if (program.getListing().getInstructionAt(r.getFromAddress()) != null &&
				!r.getFromAddress().equals(j.jump)) return true;
		}
		return false;
	}

	/** Is there another function between the start of this one and a? Then a is hardly a part of it. */
	private boolean beyond(JumpInfo j, Address a) {
		Address entry = j.function.getEntryPoint();
		if (a.compareTo(entry) < 0) return true;
		Function f = program.getFunctionManager().getFunctionAt(a);
		if (f == null) {
			FunctionIterator it = program.getFunctionManager().getFunctions(a, false);
			f = it.hasNext() ? it.next() : null;
		}
		return f != null && !f.equals(j.function) && !j.function.getBody().contains(a);
	}

	/** Do all entries lead out of this function? Then they are functions, even if nobody found them yet. */
	boolean leadsAway(JumpInfo j, Table t) {
		return t.entries().stream().allMatch(a -> beyond(j, a));
	}

	/** Is this a table of functions rather than of places in one function? */
	boolean isFunctionTable(JumpInfo j) {
		long from = j.lo > 0 && j.lo < 1024 ? j.lo : 0;
		for (long i = from; i < from + 2; i++) {
			Address t = entry(j, i);
			if (t == null || !isFunction(t) || t.equals(j.function.getEntryPoint())) return false;
		}
		return true;
	}
}
