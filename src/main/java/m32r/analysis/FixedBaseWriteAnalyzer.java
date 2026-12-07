package m32r.analysis;

import java.util.Map;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import m32r.program.BaseRegister;
import m32r.program.FixedBase;
import m32r.program.ModuleLanguage;

/**
 * Checks the claim that a register holds its base for the whole run of the program: marks every
 * instruction that gives a fixed base register another value.
 *
 * <p>Two kinds of writes keep the claim true and are not marked: a load of the base itself, in
 * one instruction or as the two halves of an address, and the restore of the register from the
 * stack, as at the end of an interrupt handler. Around any
 * other write the operands relative to the register show wrong addresses; there the base is
 * either wrong or does not hold for that part of the program.
 */
public final class FixedBaseWriteAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "M32R Fixed Base Register Writes";
	private static final String DESCRIPTION =
		"Marks the instructions that change a register the program is decoded with as a " +
			"fixed base, where addresses relative to it may be wrong.";
	private static final String BOOKMARK_CATEGORY = "Fixed Base Register";

	private static final int REGISTER_MASK = 0x0F;
	private static final int LD24_OPCODE = 0xE0;
	private static final int POP_OPCODE = 0x20;
	private static final int POP_SECOND_BYTE = 0xEF;
	private static final int SETH_OPCODE = 0xD0;
	private static final int SETH_SECOND_BYTE = 0xC0;
	private static final int THREE_OPERAND_OPCODE = 0x80;
	private static final int ADD3_SECOND_OPCODE = 0xA0;
	private static final int OR3_SECOND_OPCODE = 0xE0;
	private static final int WORD_LENGTH = 4;
	private static final int POP_LENGTH = 2;

	public FixedBaseWriteAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.DATA_TYPE_PROPOGATION.after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return ModuleLanguage.isUsedBy(program) && FixedBase.isSupported(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		Map<BaseRegister, Long> bases = FixedBase.get(program);
		if (bases.isEmpty()) {
			return false;
		}
		int marked = 0;
		for (Instruction instruction : program.getListing().getInstructions(set, true)) {
			monitor.checkCancelled();
			for (Map.Entry<BaseRegister, Long> base : bases.entrySet()) {
				if (changesBase(program, instruction, base.getKey(), base.getValue())) {
					mark(program, instruction, base.getKey(), base.getValue());
					marked++;
				}
			}
		}
		if (marked > 0) {
			log.appendMsg(NAME, marked + " instructions change a fixed base register; see the " +
				"bookmarks of category \"" + BOOKMARK_CATEGORY + "\"");
		}
		return marked > 0;
	}

	private static boolean changesBase(Program program, Instruction instruction,
			BaseRegister register, long base) {
		byte[] bytes;
		try {
			bytes = instruction.getBytes();
		}
		catch (MemoryAccessException unreadable) {
			return false;
		}
		if (!namesRegister(bytes, register) || keepsBase(bytes, register, base) ||
			isHalfOfBaseLoad(instruction, bytes, register, base)) {
			return false;
		}
		Register written = program.getRegister(register.registerName());
		for (Object result : instruction.getResultObjects()) {
			if (written.equals(result)) {
				return true;
			}
		}
		return false;
	}

	/** Every instruction that writes a general register has its number in one of these places. */
	private static boolean namesRegister(byte[] bytes, BaseRegister register) {
		return (bytes[0] & REGISTER_MASK) == register.number() ||
			(bytes[1] & REGISTER_MASK) == register.number();
	}

	private static boolean keepsBase(byte[] bytes, BaseRegister register, long base) {
		int first = bytes[0] & 0xFF;
		if (bytes.length == POP_LENGTH) {
			return first == (POP_OPCODE | register.number()) &&
				(bytes[1] & 0xFF) == POP_SECOND_BYTE;
		}
		if (bytes.length == WORD_LENGTH && first == (LD24_OPCODE | register.number())) {
			long loaded = (bytes[1] & 0xFFL) << 16 | (bytes[2] & 0xFF) << 8 | bytes[3] & 0xFF;
			return loaded == base;
		}
		return false;
	}

	/**
	 * True for SETH followed by an ADD3 or OR3 of the register with itself, when the two
	 * together load the base: the instruction is one of the pair.
	 */
	private static boolean isHalfOfBaseLoad(Instruction instruction, byte[] bytes,
			BaseRegister register, long base) {
		try {
			if (isUpperHalfLoad(bytes, register)) {
				Instruction next = instruction.getNext();
				return next != null && loadedByPair(bytes, next.getBytes(), register) == base;
			}
			Instruction previous = instruction.getPrevious();
			return previous != null &&
				loadedByPair(previous.getBytes(), bytes, register) == base;
		}
		catch (MemoryAccessException unreadable) {
			return false;
		}
	}

	private static boolean isUpperHalfLoad(byte[] bytes, BaseRegister register) {
		return bytes.length == WORD_LENGTH &&
			(bytes[0] & 0xFF) == (SETH_OPCODE | register.number()) &&
			(bytes[1] & 0xFF) == SETH_SECOND_BYTE;
	}

	/** The address a SETH and the instruction after it load into the register, or -1. */
	private static long loadedByPair(byte[] seth, byte[] second, BaseRegister register) {
		if (!isUpperHalfLoad(seth, register) || second.length != WORD_LENGTH ||
			(second[0] & 0xFF) != (THREE_OPERAND_OPCODE | register.number())) {
			return -1;
		}
		long upper = ((seth[2] & 0xFFL) << 8 | seth[3] & 0xFF) << 16;
		int lower = (second[2] & 0xFF) << 8 | second[3] & 0xFF;
		int secondOpcode = second[1] & 0xFF;
		if (secondOpcode == (ADD3_SECOND_OPCODE | register.number())) {
			return upper + (short) lower & 0xFFFFFFFFL;
		}
		if (secondOpcode == (OR3_SECOND_OPCODE | register.number())) {
			return upper | lower;
		}
		return -1;
	}

	private static void mark(Program program, Instruction instruction, BaseRegister register,
			long base) {
		program.getBookmarkManager().setBookmark(instruction.getAddress(), BookmarkType.WARNING,
			BOOKMARK_CATEGORY, String.format(
				"%s is changed here, but the program is decoded with %s fixed at 0x%08X",
				register.registerName(), register.registerName(), base));
	}
}
