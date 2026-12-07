package m32r.analysis;

import java.util.EnumMap;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import m32r.program.BaseRegister;

/**
 * How the code of a program uses the registers that can be fixed bases, counted from the bytes
 * of the image and not from its instructions, so that it is known before anything is
 * disassembled. Data that looks like an instruction is counted too; the counts are compared
 * with each other, which such noise does not change much.
 */
final class BaseRegisterUse {

	private static final int HALFWORD = 2;
	private static final int WORD = 4;
	private static final int REGISTER_COUNT = 16;
	private static final int REGISTER_MASK = 0x0F;
	private static final int PUSH_OPCODE = 0x2;
	private static final int PUSH_SECOND_BYTE = 0x7F;
	private static final int DISPLACEMENT_OPCODE = 0xA;
	private static final int LD24_OPCODE = 0xE;
	// The second opcode digits of the loads, stores and bit instructions with a displacement.
	private static final int DISPLACEMENT_FORMS = 0b0001_1111_1101_0101;

	private final int[] pushes = new int[REGISTER_COUNT];
	private final int[] accesses = new int[REGISTER_COUNT];
	private final Map<BaseRegister, Set<Long>> loadedConstants = new EnumMap<>(BaseRegister.class);

	private BaseRegisterUse() {
		for (BaseRegister register : BaseRegister.values()) {
			loadedConstants.put(register, new TreeSet<>());
		}
	}

	static BaseRegisterUse scan(Program program, TaskMonitor monitor) throws CancelledException {
		BaseRegisterUse use = new BaseRegisterUse();
		for (MemoryBlock block : program.getMemory().getBlocks()) {
			monitor.checkCancelled();
			if (block.isInitialized() && block.isExecute()) {
				use.count(block);
			}
		}
		return use;
	}

	/** How many times the register is saved on the stack, as a function does on entry. */
	int pushes(BaseRegister register) {
		return pushes[register.number()];
	}

	/** The number of saves of the register that is saved most. */
	int mostPushes() {
		int most = 0;
		for (int count : pushes) {
			most = Math.max(most, count);
		}
		return most;
	}

	/** How many loads, stores and bit instructions reach memory through the register. */
	int accesses(BaseRegister register) {
		return accesses[register.number()];
	}

	/** The same count for all sixteen registers together. */
	int allAccesses() {
		int all = 0;
		for (int count : accesses) {
			all += count;
		}
		return all;
	}

	/** The constants that LD24 instructions load into the register. */
	Set<Long> loadedConstants(BaseRegister register) {
		return loadedConstants.get(register);
	}

	private void count(MemoryBlock block) {
		byte[] bytes = new byte[(int) block.getSize()];
		try {
			block.getBytes(block.getStart(), bytes);
		}
		catch (MemoryAccessException unreadable) {
			return;
		}
		int firstHalfword = (int) Math.floorMod(-block.getStart().getOffset(), (long) HALFWORD);
		for (int offset = firstHalfword; offset + HALFWORD <= bytes.length; offset += HALFWORD) {
			countHalfword(bytes[offset] & 0xFF, bytes[offset + 1] & 0xFF);
		}
		int firstWord = (int) Math.floorMod(-block.getStart().getOffset(), (long) WORD);
		for (int offset = firstWord; offset + WORD <= bytes.length; offset += WORD) {
			countWord(bytes, offset);
		}
	}

	private void countHalfword(int first, int second) {
		if (first >> 4 == PUSH_OPCODE && second == PUSH_SECOND_BYTE) {
			pushes[first & REGISTER_MASK]++;
		}
	}

	private void countWord(byte[] bytes, int offset) {
		int first = bytes[offset] & 0xFF;
		int second = bytes[offset + 1] & 0xFF;
		if (first >> 4 == DISPLACEMENT_OPCODE && (DISPLACEMENT_FORMS >> (second >> 4) & 1) == 1) {
			accesses[second & REGISTER_MASK]++;
		}
		if (first >> 4 == LD24_OPCODE) {
			long constant = (long) second << 16 | (bytes[offset + 2] & 0xFF) << 8 |
				bytes[offset + 3] & 0xFF;
			for (BaseRegister register : BaseRegister.values()) {
				if (register.number() == (first & REGISTER_MASK)) {
					loadedConstants.get(register).add(constant);
				}
			}
		}
	}
}
