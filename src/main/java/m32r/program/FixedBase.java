package m32r.program;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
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
 * The data base addresses a program keeps in registers for its whole run.
 *
 * <p>A base is part of how an instruction is decoded: with it, operands relative to the
 * register are shown and resolved as absolute addresses. It is stored in the program, in two
 * context fields of the language and as the value of the register.
 */
public final class FixedBase {

	private FixedBase() {
	}

	/** True if the language of the program can show base-relative operands as addresses. */
	public static boolean isSupported(Program program) {
		for (BaseRegister register : BaseRegister.values()) {
			if (program.getRegister(register.baseField()) == null ||
				program.getRegister(register.validField()) == null) {
				return false;
			}
		}
		return true;
	}

	/** Returns the bases new instructions are decoded with. */
	public static Map<BaseRegister, Long> get(Program program) {
		Map<BaseRegister, Long> bases = new EnumMap<>(BaseRegister.class);
		if (!isSupported(program)) {
			return bases;
		}
		RegisterValue stored =
			program.getProgramContext().getDisassemblyContext(program.getMinAddress());
		for (BaseRegister register : BaseRegister.values()) {
			if (fieldValue(program, stored, register.validField()) == 1) {
				bases.put(register, fieldValue(program, stored, register.baseField()));
			}
		}
		return bases;
	}

	/**
	 * Returns the bases a program had before Ghidra decoded it again for a new version of the
	 * language. That step discards the context fields, so {@link #get} finds nothing afterwards,
	 * but the values of the registers themselves are kept.
	 */
	public static Map<BaseRegister, Long> getKeptAsRegisterValues(Program program) {
		Map<BaseRegister, Long> bases = new EnumMap<>(BaseRegister.class);
		ProgramContext context = program.getProgramContext();
		for (BaseRegister register : BaseRegister.values()) {
			BigInteger value = context.getValue(program.getRegister(register.registerName()),
				program.getMinAddress(), false);
			if (value != null) {
				bases.put(register, value.longValue());
			}
		}
		return bases;
	}

	/**
	 * Sets bases in a program that has not been disassembled yet.
	 *
	 * @throws ContextChangeException if the program already has instructions
	 */
	public static void setBeforeDisassembly(Program program, Map<BaseRegister, Long> bases)
			throws ContextChangeException {
		for (Map.Entry<BaseRegister, Long> base : bases.entrySet()) {
			BaseRegister register = base.getKey();
			for (RegisterValue field : fieldValues(program, register, OptionalLong.of(base.getValue()))) {
				setEverywhere(program, field);
			}
			setRegisterEverywhere(program, register, OptionalLong.of(base.getValue()));
			setDefault(program, register, OptionalLong.of(base.getValue()));
		}
	}

	/**
	 * Sets or removes bases in a program that may have instructions, and decodes them again at
	 * the same addresses. An empty value removes the base of its register. The program must be
	 * open with exclusive access.
	 */
	public static void change(Program program, Map<BaseRegister, OptionalLong> changes,
			TaskMonitor monitor) throws Exception {
		for (Map.Entry<BaseRegister, OptionalLong> change : changes.entrySet()) {
			setDefault(program, change.getKey(), change.getValue());
			setRegisterEverywhere(program, change.getKey(), change.getValue());
		}
		decodeInstructionsAgain(program, monitor);
		storeWhereNoInstructionIs(program, changes, monitor);
	}

	/** True if the program has at least one instruction. */
	public static boolean hasInstructions(Program program) {
		return program.getListing().getNumInstructions() > 0;
	}

	private static long fieldValue(Program program, RegisterValue context, String field) {
		return context.getRegisterValue(program.getRegister(field))
				.getUnsignedValueIgnoreMask()
				.longValue();
	}

	/** The values of the two context fields of a register that has the given base, or none. */
	private static List<RegisterValue> fieldValues(Program program, BaseRegister register,
			OptionalLong base) {
		List<RegisterValue> values = new ArrayList<>();
		values.add(new RegisterValue(program.getRegister(register.baseField()),
			BigInteger.valueOf(base.orElse(0))));
		values.add(new RegisterValue(program.getRegister(register.validField()),
			base.isPresent() ? BigInteger.ONE : BigInteger.ZERO));
		return values;
	}

	/**
	 * The default is what instructions are decoded with wherever the program stores no context.
	 * The context stored with existing instructions cannot be changed, but decoding them again
	 * discards it (the language asks for that with its resetContextOnUpgrade property). The
	 * default lasts only while the program is open, which is why a base is also stored wherever
	 * no instruction is.
	 */
	private static void setDefault(Program program, BaseRegister register, OptionalLong base) {
		ProgramContext context = program.getProgramContext();
		RegisterValue defaults = context.getDefaultDisassemblyContext();
		for (RegisterValue field : fieldValues(program, register, base)) {
			defaults = defaults.assign(field.getRegister(), field.getUnsignedValueIgnoreMask());
		}
		context.setDefaultDisassemblyContext(defaults);
	}

	/** Setting the language a program already has decodes every instruction again. */
	private static void decodeInstructionsAgain(Program program, TaskMonitor monitor)
			throws Exception {
		program.setLanguage(program.getLanguage(), program.getCompilerSpec().getCompilerSpecID(),
			true, monitor);
	}

	/** Makes instructions that are created later, in any session, decode with the bases. */
	private static void storeWhereNoInstructionIs(Program program,
			Map<BaseRegister, OptionalLong> changes, TaskMonitor monitor)
			throws ContextChangeException, CancelledException {
		AddressSet withoutInstructions = new AddressSet(program.getMemory());
		for (Instruction instruction : program.getListing().getInstructions(true)) {
			monitor.checkCancelled();
			withoutInstructions.delete(instruction.getMinAddress(), instruction.getMaxAddress());
		}
		List<RegisterValue> fields = new ArrayList<>();
		changes.forEach(
			(register, base) -> fields.addAll(fieldValues(program, register, base)));
		ProgramContext context = program.getProgramContext();
		for (AddressRange range : withoutInstructions) {
			monitor.checkCancelled();
			for (RegisterValue field : fields) {
				context.setRegisterValue(range.getMinAddress(), range.getMaxAddress(), field);
			}
		}
	}

	/** Gives the register its base as a value the decompiler can use, or takes it away. */
	private static void setRegisterEverywhere(Program program, BaseRegister register,
			OptionalLong base) throws ContextChangeException {
		Register programRegister = program.getRegister(register.registerName());
		if (base.isPresent()) {
			setEverywhere(program,
				new RegisterValue(programRegister, BigInteger.valueOf(base.getAsLong())));
			return;
		}
		ProgramContext context = program.getProgramContext();
		for (MemoryBlock block : program.getMemory().getBlocks()) {
			context.remove(block.getStart(), block.getEnd(), programRegister);
		}
	}

	private static void setEverywhere(Program program, RegisterValue value)
			throws ContextChangeException {
		ProgramContext context = program.getProgramContext();
		for (MemoryBlock block : program.getMemory().getBlocks()) {
			context.setRegisterValue(block.getStart(), block.getEnd(), value);
		}
	}
}
