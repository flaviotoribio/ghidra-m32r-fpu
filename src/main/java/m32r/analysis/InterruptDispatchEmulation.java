package m32r.analysis;

import ghidra.pcode.emu.PcodeThread;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.FlowType;

/**
 * Runs the external interrupt handler of a program in the emulator, as if the interrupt
 * controller reported a given table entry, up to the indirect call or jump that leaves it.
 */
class InterruptDispatchEmulation {

	private static final long EXTERNAL_INTERRUPT_VECTOR = 0x80;
	private static final int VECTOR_REGISTER_SIZE = 2;
	private static final int MAXIMUM_STEPS = 500;

	private final Address vectorRegister;
	private final ProgramImageEmulator emulator;

	InterruptDispatchEmulation(Program program, Address vectorRegister) {
		this.vectorRegister = vectorRegister;
		this.emulator = new ProgramImageEmulator(program);
	}

	/** Returns where the handler goes for this table entry, or null if it goes nowhere. */
	Address findHandler(Address tableEntry) {
		try {
			return runToIndirectFlow(tableEntry);
		}
		catch (RuntimeException emulationFailed) {
			return null;
		}
	}

	private Address runToIndirectFlow(Address tableEntry) {
		emulator.writeMemory(vectorRegister, tableEntry.getOffset(), VECTOR_REGISTER_SIZE);
		PcodeThread<byte[]> thread =
			emulator.startThread(vectorRegister.getNewAddress(EXTERNAL_INTERRUPT_VECTOR));

		for (int step = 0; step < MAXIMUM_STEPS; step++) {
			FlowType flow = emulator.flowAt(thread.getCounter());
			if (flow == null || flow.isTerminal()) {
				return null;
			}
			thread.stepInstruction();
			if (flow.isComputed()) {
				return thread.getCounter();
			}
		}
		return null;
	}
}
