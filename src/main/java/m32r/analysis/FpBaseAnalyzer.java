package m32r.analysis;

import java.math.BigInteger;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.pcode.emu.PcodeThread;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.ContextChangeException;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.ProgramContext;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.FlowType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Finds the data base address a program keeps in FP and tells the language about it, so that
 * FP-relative operands are shown and resolved as absolute addresses.
 *
 * Such a program loads FP in its start-up code, before it calls anything, and never changes it.
 * This analyzer runs the start-up code from the reset vector in the emulator up to its first
 * call. A program that uses FP as a frame pointer has no address in it at that point and gets
 * no base. The analyzer must run before anything is disassembled, because the base is part of
 * how an instruction is decoded.
 */
public final class FpBaseAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "M32R FP Base";
	private static final String DESCRIPTION =
		"Finds the data base address the start-up code loads into FP and shows FP-relative " +
			"operands as absolute addresses.";
	private static final String PROCESSOR_NAME = "m32r";

	private static final String BASE_OPTION = "Base address";
	private static final String BASE_OPTION_DESCRIPTION =
		"The address FP holds, in hexadecimal. Leave empty to find it from the start-up code.";

	private static final String BASE_FIELD = "fp_base";
	private static final String VALID_FIELD = "fp_base_valid";
	private static final String FP_REGISTER = "FP";

	private static final long RESET_VECTOR = 0x0;
	private static final int MAXIMUM_STEPS = 5000;
	private static final int HEXADECIMAL = 16;

	private String baseOption = "";

	public FpBaseAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
		setPriority(AnalysisPriority.FORMAT_ANALYSIS);
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return PROCESSOR_NAME.equals(program.getLanguage().getProcessor().toString()) &&
			program.getRegister(BASE_FIELD) != null && program.getRegister(VALID_FIELD) != null;
	}

	@Override
	public void registerOptions(Options options, Program program) {
		options.registerOption(BASE_OPTION, baseOption, null, BASE_OPTION_DESCRIPTION);
	}

	@Override
	public void optionsChanged(Options options, Program program) {
		baseOption = options.getString(BASE_OPTION, baseOption);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		Long base = baseOption.isBlank() ? findBaseInStartupCode(program, monitor)
				: Long.valueOf(Long.parseLong(baseOption.trim(), HEXADECIMAL));
		if (base == null) {
			return false;
		}
		try {
			setEverywhere(program, program.getRegister(BASE_FIELD), base);
			setEverywhere(program, program.getRegister(VALID_FIELD), 1);
			setEverywhere(program, program.getRegister(FP_REGISTER), base);
		}
		catch (ContextChangeException alreadyDisassembled) {
			log.appendMsg(NAME, "the FP base cannot be changed where instructions already exist");
			return false;
		}
		log.appendMsg(NAME, String.format("FP base 0x%08X", base));
		return true;
	}

	/** Returns the value FP has at the first call of the start-up code, or null if it is no data address. */
	private static Long findBaseInStartupCode(Program program, TaskMonitor monitor)
			throws CancelledException {
		Address resetVector =
			program.getAddressFactory().getDefaultAddressSpace().getAddress(RESET_VECTOR);
		if (!program.getMemory().contains(resetVector)) {
			return null;
		}
		ProgramImageEmulator emulator = new ProgramImageEmulator(program);
		Register fp = program.getRegister(FP_REGISTER);
		try {
			PcodeThread<byte[]> thread = emulator.startThread(resetVector);
			for (int step = 0; step < MAXIMUM_STEPS; step++) {
				monitor.checkCancelled();
				FlowType flow = emulator.flowAt(thread.getCounter());
				long base = emulator.readRegister(thread, fp);
				if (flow == null || flow.isTerminal()) {
					return null;
				}
				if (flow.isCall()) {
					return isDataAddress(program, base) ? Long.valueOf(base) : null;
				}
				thread.stepInstruction();
			}
		}
		catch (RuntimeException emulationFailed) {
			// No base found; operands stay register-relative.
		}
		return null;
	}

	/** A base makes sense only where the program has memory that is not its own image. */
	private static boolean isDataAddress(Program program, long offset) {
		if (offset == 0) {
			return false;
		}
		Address address = program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
		MemoryBlock block = program.getMemory().getBlock(address);
		return block != null && !block.isInitialized();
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
