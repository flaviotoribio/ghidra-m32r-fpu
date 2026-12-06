package m32r.program;

import java.math.BigInteger;
import java.util.OptionalLong;

import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.ContextChangeException;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.ProgramContext;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * The data base address a program keeps in FP.
 *
 * <p>The base is part of how an instruction is decoded: with it, FP-relative operands are shown
 * and resolved as absolute addresses. It is stored in the program, in two context fields of the
 * language and as the value of the FP register.
 */
public final class FpBase {

	private static final String BASE_FIELD = "fp_base";
	private static final String VALID_FIELD = "fp_base_valid";
	private static final String FP_REGISTER = "FP";

	private FpBase() {
	}

	/** True if the language of the program can show FP-relative operands as addresses. */
	public static boolean isSupported(Program program) {
		return program.getRegister(BASE_FIELD) != null && program.getRegister(VALID_FIELD) != null;
	}

	/** Returns the base new instructions are decoded with, if the program has one. */
	public static OptionalLong get(Program program) {
		if (!isSupported(program)) {
			return OptionalLong.empty();
		}
		ProgramContext context = program.getProgramContext();
		RegisterValue stored =
			context.getDisassemblyContext(program.getMinAddress());
		BigInteger valid = stored.getRegisterValue(program.getRegister(VALID_FIELD))
				.getUnsignedValueIgnoreMask();
		if (!BigInteger.ONE.equals(valid)) {
			return OptionalLong.empty();
		}
		return OptionalLong.of(stored.getRegisterValue(program.getRegister(BASE_FIELD))
				.getUnsignedValueIgnoreMask()
				.longValue());
	}

	/**
	 * Sets the base of a program that has not been disassembled yet.
	 *
	 * @throws ContextChangeException if the program already has instructions
	 */
	public static void setBeforeDisassembly(Program program, long base)
			throws ContextChangeException {
		setEverywhere(program, program.getRegister(BASE_FIELD), base);
		setEverywhere(program, program.getRegister(VALID_FIELD), 1);
		setEverywhere(program, program.getRegister(FP_REGISTER), base);
		setDefault(program, base);
	}

	/**
	 * Sets the base of a program that may have instructions, and decodes them again with it at
	 * the same addresses. The program must be open with exclusive access.
	 */
	public static void change(Program program, long base, TaskMonitor monitor) throws Exception {
		setDefault(program, base);
		setEverywhere(program, program.getRegister(FP_REGISTER), base);
		decodeInstructionsAgain(program, monitor);
		storeWhereNoInstructionIs(program, base, monitor);
	}

	/** True if the program has at least one instruction. */
	public static boolean hasInstructions(Program program) {
		return program.getListing().getNumInstructions() > 0;
	}

	/**
	 * The default is what instructions are decoded with wherever the program stores no context.
	 * The context stored with existing instructions cannot be changed, but decoding them again
	 * discards it (the language asks for that with its resetContextOnUpgrade property). The
	 * default lasts only while the program is open, which is why the base is also stored
	 * wherever no instruction is.
	 */
	private static void setDefault(Program program, long base) {
		ProgramContext context = program.getProgramContext();
		context.setDefaultDisassemblyContext(context.getDefaultDisassemblyContext()
				.assign(program.getRegister(BASE_FIELD), BigInteger.valueOf(base))
				.assign(program.getRegister(VALID_FIELD), BigInteger.ONE));
	}

	/** Setting the language a program already has decodes every instruction again. */
	private static void decodeInstructionsAgain(Program program, TaskMonitor monitor)
			throws Exception {
		program.setLanguage(program.getLanguage(), program.getCompilerSpec().getCompilerSpecID(),
			true, monitor);
	}

	/** Makes instructions that are created later, in any session, decode with the base. */
	private static void storeWhereNoInstructionIs(Program program, long base, TaskMonitor monitor)
			throws ContextChangeException, CancelledException {
		AddressSet withoutInstructions = new AddressSet(program.getMemory());
		for (Instruction instruction : program.getListing().getInstructions(true)) {
			monitor.checkCancelled();
			withoutInstructions.delete(instruction.getMinAddress(), instruction.getMaxAddress());
		}
		ProgramContext context = program.getProgramContext();
		RegisterValue baseValue =
			new RegisterValue(program.getRegister(BASE_FIELD), BigInteger.valueOf(base));
		RegisterValue validValue =
			new RegisterValue(program.getRegister(VALID_FIELD), BigInteger.ONE);
		for (AddressRange range : withoutInstructions) {
			monitor.checkCancelled();
			context.setRegisterValue(range.getMinAddress(), range.getMaxAddress(), baseValue);
			context.setRegisterValue(range.getMinAddress(), range.getMaxAddress(), validValue);
		}
	}

	private static void setEverywhere(Program program, Register register, long value)
			throws ContextChangeException {
		ProgramContext context = program.getProgramContext();
		RegisterValue registerValue = new RegisterValue(register, BigInteger.valueOf(value));
		for (MemoryBlock block : program.getMemory().getBlocks()) {
			context.setRegisterValue(block.getStart(), block.getEnd(), registerValue);
		}
	}
}
