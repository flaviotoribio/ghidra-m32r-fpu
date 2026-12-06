package m32r.analysis;

import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.PseudoInstruction;
import ghidra.pcode.emu.PcodeEmulator;
import ghidra.pcode.emu.PcodeThread;
import ghidra.pcode.utils.Utils;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.FlowType;

/**
 * Runs the external interrupt handler of a program in the emulator, as if the interrupt
 * controller reported a given table entry, up to the indirect call or jump that leaves it.
 */
class InterruptDispatchEmulation {

	private static final long EXTERNAL_INTERRUPT_VECTOR = 0x80;
	private static final long SCRATCH_STACK_TOP = 0x7FFF0000L;
	private static final int VECTOR_REGISTER_SIZE = 2;
	private static final int MAXIMUM_STEPS = 500;

	private final Program program;
	private final Address vectorRegister;
	private final PcodeEmulator emulator;
	private final PseudoDisassembler disassembler;

	InterruptDispatchEmulation(Program program, Address vectorRegister) {
		this.program = program;
		this.vectorRegister = vectorRegister;
		this.emulator = new PcodeEmulator(program.getLanguage());
		this.disassembler = new PseudoDisassembler(program);
		loadProgramMemory();
	}

	// Memory without contents and the registers start as zero: the handler reads peripheral
	// registers and saves registers it never set.
	private void loadProgramMemory() {
		for (MemoryBlock block : program.getMemory().getBlocks()) {
			byte[] bytes = new byte[(int) block.getSize()];
			if (block.isInitialized()) {
				try {
					block.getBytes(block.getStart(), bytes);
				}
				catch (MemoryAccessException unreadable) {
					continue;
				}
			}
			emulator.getSharedState().setVar(block.getStart(), bytes.length, false, bytes);
		}
	}

	private void clearRegisters(PcodeThread<byte[]> thread) {
		for (Register register : program.getLanguage().getRegisters()) {
			if (register.isBaseRegister() && !register.isProcessorContext()) {
				thread.getState().setVar(register, new byte[register.getNumBytes()]);
			}
		}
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
		boolean bigEndian = program.getLanguage().isBigEndian();
		emulator.getSharedState().setVar(vectorRegister, VECTOR_REGISTER_SIZE, false,
			Utils.longToBytes(tableEntry.getOffset(), VECTOR_REGISTER_SIZE, bigEndian));

		PcodeThread<byte[]> thread = emulator.newThread();
		clearRegisters(thread);
		Register stackPointer = program.getCompilerSpec().getStackPointer();
		thread.getState().setVar(stackPointer,
			Utils.longToBytes(SCRATCH_STACK_TOP, stackPointer.getNumBytes(), bigEndian));
		thread.overrideCounter(vectorRegister.getNewAddress(EXTERNAL_INTERRUPT_VECTOR));
		thread.overrideContextWithDefault();

		for (int step = 0; step < MAXIMUM_STEPS; step++) {
			FlowType flow = flowAt(thread.getCounter());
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

	private FlowType flowAt(Address address) {
		try {
			PseudoInstruction instruction = disassembler.disassemble(address);
			return instruction == null ? null : instruction.getFlowType();
		}
		catch (Exception undecodable) {
			return null;
		}
	}
}
