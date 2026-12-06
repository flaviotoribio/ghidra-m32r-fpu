package m32r.analysis;

import ghidra.pcode.emu.PcodeThread;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.FlowType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Finds the data base address of a program by running its start-up code in the emulator: the
 * code loads FP before it calls anything.
 */
public final class FpBaseFinder {

	private static final String FP_REGISTER = "FP";
	private static final long RESET_VECTOR = 0x0;
	private static final int MAXIMUM_STEPS = 5000;

	private FpBaseFinder() {
	}

	/**
	 * Returns the value FP has at the first call of the start-up code, or null if it is no data
	 * address.
	 *
	 * @param language the language to run the code with: that of the program, or the language
	 *            of this module the program is about to be moved to
	 */
	public static Long find(Program program, Language language, TaskMonitor monitor)
			throws CancelledException {
		Address resetVector =
			program.getAddressFactory().getDefaultAddressSpace().getAddress(RESET_VECTOR);
		if (!program.getMemory().contains(resetVector)) {
			return null;
		}
		ProgramImageEmulator emulator = new ProgramImageEmulator(program, language);
		Register fp = language.getRegister(FP_REGISTER);
		if (fp == null) {
			return null;
		}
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
}
