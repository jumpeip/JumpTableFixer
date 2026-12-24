package jtfix;

import java.util.*;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.*;

/** What the p-code in front of an unrecovered jump says about where it goes. */
final class JumpInfo {

	enum Kind { CONSTANTS, TABLE, POINTER, OTHER }

	final Function function;
	final Address jump;
	Kind kind = Kind.OTHER;
	Set<Long> constants;            // CONSTANTS: every value the target can have
	long pointer;                   // POINTER: the fixed address the target is read from, 0 if not needed
	// TABLE: target = targetBase + targetScale * load(tableBase + stride * index)
	long tableBase, stride, targetBase, targetScale;
	int entrySize;
	boolean signed;
	long lo = Long.MIN_VALUE, hi = Long.MAX_VALUE;    // index range, as far as known

	private final Map<Varnode, long[]> guards = new IdentityHashMap<>();
	private final Map<Varnode, Set<Long>> not = new IdentityHashMap<>();

	/** base + scale * x; x is null for a constant. */
	private record Linear(long base, long scale, Varnode x) {
	}

	JumpInfo(Function function, PcodeOp op) {
		this.function = function;
		this.jump = op.getSeqnum().getTarget();
		// Already a direct call: the decompiler knows the (imported) function behind the pointer
		if (op.getOpcode() == PcodeOp.CALL) kind = Kind.POINTER;
		else analyze(op);
	}

	boolean bounded() {
		return lo != Long.MIN_VALUE && hi != Long.MAX_VALUE && hi >= lo;
	}

	private void analyze(PcodeOp op) {
		Varnode target = op.getInput(0);
		constants = constants(target);
		if (constants != null) {
			kind = Kind.CONSTANTS;
			return;
		}
		Linear t = linear(target, 0);
		if (t == null || t.x == null) return;
		Varnode v = t.x;
		PcodeOp def = v.getDef();
		while (def != null && (def.getOpcode() == PcodeOp.INT_ZEXT || def.getOpcode() == PcodeOp.INT_SEXT ||
			isCopy(def))) {
			signed |= def.getOpcode() == PcodeOp.INT_SEXT;
			v = def.getInput(0);
			def = v.getDef();
		}
		if (v.isAddress() && t.base == 0 && t.scale == 1) {       // global variable holding the target
			kind = Kind.POINTER;
			pointer = v.getOffset();
			return;
		}
		if (def == null || def.getOpcode() != PcodeOp.LOAD) return;
		Linear a = linear(def.getInput(1), 0);
		if (a == null) return;
		if (a.x == null) {
			kind = Kind.POINTER;
			pointer = a.base;
			return;
		}
		entrySize = v.getSize();
		if (Math.abs(a.scale) < entrySize || a.base == 0 || entrySize > 8) return;
		kind = Kind.TABLE;
		tableBase = a.base;
		stride = a.scale;
		targetBase = t.base;
		targetScale = t.scale;
		collectGuards(op);
		long[] r = range(a.x, 0);
		lo = r[0];
		hi = r[1];
	}

	private static boolean isCopy(PcodeOp op) {
		return op.getOpcode() == PcodeOp.COPY || op.getOpcode() == PcodeOp.CAST;
	}

	private static Varnode strip(Varnode v) {
		for (int i = 0; i < 32 && v.getDef() != null && isCopy(v.getDef()); i++) v = v.getDef().getInput(0);
		return v;
	}

	/** Sign extended value of a constant. */
	private static long value(Varnode v) {
		int shift = 64 - 8 * Math.min(8, v.getSize());
		return v.getOffset() << shift >> shift;
	}

	private static Linear linear(Varnode v, int depth) {
		if (v.isConstant()) return new Linear(value(v), 0, null);
		PcodeOp d = v.getDef();
		Linear leaf = new Linear(0, 1, v);
		if (d == null || depth > 24) return leaf;
		switch (d.getOpcode()) {
			case PcodeOp.COPY:
			case PcodeOp.CAST:
				return linear(d.getInput(0), depth + 1);
			case PcodeOp.INT_ADD:
			case PcodeOp.PTRSUB:
				return sum(linear(d.getInput(0), depth + 1), linear(d.getInput(1), depth + 1), 1);
			case PcodeOp.INT_SUB:
				return sum(linear(d.getInput(0), depth + 1), linear(d.getInput(1), depth + 1), -1);
			case PcodeOp.PTRADD:
				return sum(linear(d.getInput(0), depth + 1), linear(d.getInput(1), depth + 1), value(d.getInput(2)));
			case PcodeOp.INT_2COMP:
				return sum(new Linear(0, 0, null), linear(d.getInput(0), depth + 1), -1);
			case PcodeOp.INT_MULT:
				if (d.getInput(1).isConstant()) {
					return sum(new Linear(0, 0, null), linear(d.getInput(0), depth + 1), value(d.getInput(1)));
				}
				return leaf;
			case PcodeOp.INT_LEFT:
				if (d.getInput(1).isConstant() && d.getInput(1).getOffset() < 32) {
					return sum(new Linear(0, 0, null), linear(d.getInput(0), depth + 1), 1L << d.getInput(1).getOffset());
				}
				return leaf;
			case PcodeOp.INT_ZEXT:
				if (d.getInput(0).isConstant()) return new Linear(d.getInput(0).getOffset(), 0, null);
				return leaf;
			case PcodeOp.INT_SEXT:
				if (d.getInput(0).isConstant()) return new Linear(value(d.getInput(0)), 0, null);
				return leaf;
			default:
				return leaf;
		}
	}

	private static Linear sum(Linear a, Linear b, long factor) {
		if (a == null || b == null) return null;
		long base = a.base + b.base * factor, scale = b.scale * factor;
		if (a.x == null) return new Linear(base, scale, b.x);
		if (b.x == null) return new Linear(base, a.scale, a.x);
		return strip(a.x) == strip(b.x) ? new Linear(base, a.scale + scale, a.x) : null;
	}

	/**
	 * All values v can have if they are known. A value on the stack passes calls (INDIRECT): the callee could change
	 * it, but the slot holds a code address pushed by this function.
	 */
	private static Set<Long> constants(Varnode v) {
		Set<Long> out = new TreeSet<>();
		Set<Varnode> seen = Collections.newSetFromMap(new IdentityHashMap<>());
		Deque<Varnode> todo = new ArrayDeque<>(List.of(v));
		while (!todo.isEmpty()) {
			Varnode n = todo.pop();
			if (!seen.add(n)) continue;
			if (seen.size() > 2000) return null;
			PcodeOp d = n.getDef();
			int c = d == null ? -1 : d.getOpcode();
			if (c == PcodeOp.MULTIEQUAL) {
				todo.addAll(Arrays.asList(d.getInputs()));
				continue;
			}
			if (c == PcodeOp.INDIRECT || c == PcodeOp.COPY || c == PcodeOp.CAST) {
				todo.add(d.getInput(0));
				continue;
			}
			Linear l = linear(n, 0);
			if (l == null || l.x != null) return null;
			out.add(l.base);
			if (out.size() > 64) return null;
		}
		return out.isEmpty() ? null : out;
	}

	/** Conditions that hold on the only way to the jump. */
	private void collectGuards(PcodeOp op) {
		PcodeBlock b = op.getParent();
		for (int i = 0; i < 32 && b != null && b.getInSize() == 1; i++) {
			PcodeBlock p = b.getIn(0);
			if (p instanceof PcodeBlockBasic basic && p.getOutSize() == 2 && p.getTrueOut() != p.getFalseOut()) {
				PcodeOp last = basic.getLastOp();
				if (last != null && last.getOpcode() == PcodeOp.CBRANCH) {
					guard(last.getInput(1), p.getTrueOut() == b, 0);
				}
			}
			b = p;
		}
	}

	private void guard(Varnode cond, boolean truth, int depth) {
		PcodeOp d = strip(cond).getDef();
		if (d == null || depth > 8) return;
		int c = d.getOpcode();
		if (c == PcodeOp.BOOL_NEGATE) {
			guard(d.getInput(0), !truth, depth + 1);
			return;
		}
		if (c == PcodeOp.BOOL_AND && truth || c == PcodeOp.BOOL_OR && !truth) {
			guard(d.getInput(0), truth, depth + 1);
			guard(d.getInput(1), truth, depth + 1);
			return;
		}
		if (c == PcodeOp.INT_EQUAL && !truth || c == PcodeOp.INT_NOTEQUAL && truth) {
			if (!d.getInput(1).isConstant()) return;
			Varnode v = strip(d.getInput(0));
			long k = value(d.getInput(1));
			not.computeIfAbsent(v, x -> new TreeSet<>()).add(k);
			Linear l = linear(v, 0);
			if (l != null && l.x != null && l.scale == 1) {
				not.computeIfAbsent(strip(l.x), x -> new TreeSet<>()).add(k - l.base);
			}
			return;
		}
		boolean less = c == PcodeOp.INT_LESS || c == PcodeOp.INT_SLESS;
		boolean isSigned = c == PcodeOp.INT_SLESS || c == PcodeOp.INT_SLESSEQUAL;
		if (!less && c != PcodeOp.INT_LESSEQUAL && c != PcodeOp.INT_SLESSEQUAL) return;
		Varnode a = d.getInput(0), b = d.getInput(1);
		if (a.isConstant() == b.isConstant()) return;
		boolean upper = b.isConstant() == truth;             // v < k, or not k < v
		Varnode v = strip(b.isConstant() ? a : b);
		Varnode kv = b.isConstant() ? b : a;
		long k = isSigned ? value(kv) : kv.getOffset();
		if (!isSigned && k < 0) return;
		boolean strict = less == truth;                      // not (a <= b) is b < a
		long from = Long.MIN_VALUE, to = Long.MAX_VALUE;
		if (upper) {
			to = strict ? k - 1 : k;
			if (!isSigned) from = 0;
		}
		else {
			from = strict ? k + 1 : k;
		}
		limit(v, from, to);
		Linear l = linear(v, 0);                             // x + 5 < 10 also limits x
		if (l != null && l.x != null && l.scale == 1 && strip(l.x) != v) {
			limit(strip(l.x), from == Long.MIN_VALUE ? from : from - l.base, to == Long.MAX_VALUE ? to : to - l.base);
		}
	}

	private void limit(Varnode v, long from, long to) {
		long[] g = guards.computeIfAbsent(v, x -> new long[] { Long.MIN_VALUE, Long.MAX_VALUE });
		g[0] = Math.max(g[0], from);
		g[1] = Math.min(g[1], to);
	}

	private long[] range(Varnode v, int depth) {
		v = strip(v);
		if (v.isConstant()) return new long[] { value(v), value(v) };
		long[] r = { Long.MIN_VALUE, Long.MAX_VALUE };
		if (v.getSize() == 1) r = new long[] { 0, 255 };
		PcodeOp d = v.getDef();
		if (d != null && depth < 16) {
			long[] a = d.getNumInputs() > 0 ? range(d.getInput(0), depth + 1) : r;
			boolean known = a[0] != Long.MIN_VALUE && a[1] != Long.MAX_VALUE;
			boolean constant = d.getNumInputs() > 1 && d.getInput(1).isConstant();
			long k = constant ? value(d.getInput(1)) : 0;
			switch (d.getOpcode()) {
				case PcodeOp.INT_ZEXT:
					if (known && a[0] >= 0) r = a;
					break;
				case PcodeOp.INT_SEXT:
					// An unsigned byte says nothing about its signed value
					if (known && a[1] < 1L << (8 * d.getInput(0).getSize() - 1)) r = a;
					break;
				case PcodeOp.INT_ADD:
					if (constant && known) r = new long[] { a[0] + k, a[1] + k };
					break;
				case PcodeOp.INT_AND:
					if (!constant) break;
					if (k > 0) r = new long[] { 0, known && a[0] >= 0 ? Math.min(a[1], k) : k };
					else if (k < 0 && Long.bitCount(-k) == 1 && known && a[0] >= 0) r = new long[] { a[0] & k, a[1] & k };
					break;
				case PcodeOp.INT_RIGHT:
					if (constant && k >= 0 && k < 64 && known && a[0] >= 0) r = new long[] { a[0] >> k, a[1] >> k };
					break;
				case PcodeOp.INT_REM:
					if (constant && k > 0) r = new long[] { 0, k - 1 };
					break;
				case PcodeOp.SUBPIECE:
					if (k == 0 && constant && known && a[0] >= 0 &&
						(v.getSize() >= 8 || a[1] < 1L << (8 * v.getSize()))) r = a;
					break;
				default:
			}
		}
		long[] g = guards.get(v);
		if (g != null) r = new long[] { Math.max(r[0], g[0]), Math.min(r[1], g[1]) };
		Set<Long> n = not.getOrDefault(v, Set.of());
		while (r[0] != Long.MIN_VALUE && r[0] < r[1] && n.contains(r[0])) r[0]++;
		while (r[1] != Long.MAX_VALUE && r[0] < r[1] && n.contains(r[1])) r[1]--;
		return r;
	}
}
