package m32r.analysis;

import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.PseudoInstruction;
import ghidra.pcode.emu.PcodeEmulator;
import ghidra.pcode.emu.PcodeThread;
import ghidra.pcode.exec.PcodeExecutorStatePiece.Reason;
import ghidra.pcode.utils.Utils;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.FlowType;

/**
 * A p-code emulator loaded with the memory of a program, for analyzers that find things out by
 * running a piece of the program. Memory without contents and all registers start as zero.
 */
class ProgramImageEmulator {

	private static final long SCRATCH_STACK_TOP = 0x7FFF0000L;

	private final Program program;
	private final Language language;
	private final PcodeEmulator emulator;
	private final PseudoDisassembler disassembler;

	ProgramImageEmulator(Program program) {
		this(program, program.getLanguage());
	}

	/**
	 * Runs the image of a program with another language of the same processor than the one the
	 * program has. Only where an instruction goes ({@link #flowAt}) is still taken from the
	 * language of the program.
	 */
	ProgramImageEmulator(Program program, Language language) {
		this.program = program;
		this.language = language;
		this.emulator = new PcodeEmulator(language);
		this.disassembler = new PseudoDisassembler(program);
		loadProgramMemory();
	}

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

	/** A thread about to run at the given address, with cleared registers and a scratch stack. */
	PcodeThread<byte[]> startThread(Address start) {
		PcodeThread<byte[]> thread = emulator.newThread();
		for (Register register : language.getRegisters()) {
			if (register.isBaseRegister() && !register.isProcessorContext()) {
				thread.getState().setVar(register, new byte[register.getNumBytes()]);
			}
		}
		writeRegister(thread, language.getDefaultCompilerSpec().getStackPointer(), SCRATCH_STACK_TOP);
		thread.overrideCounter(start);
		thread.overrideContextWithDefault();
		return thread;
	}

	void writeMemory(Address address, long value, int size) {
		emulator.getSharedState().setVar(address, size, false, toBytes(value, size));
	}

	void writeRegister(PcodeThread<byte[]> thread, Register register, long value) {
		thread.getState().setVar(register, toBytes(value, register.getNumBytes()));
	}

	long readRegister(PcodeThread<byte[]> thread, Register register) {
		byte[] bytes = thread.getState().getVar(register, Reason.INSPECT);
		return Utils.bytesToLong(bytes, bytes.length, language.isBigEndian());
	}

	/** The flow of the instruction at an address, or null if there is none. */
	FlowType flowAt(Address address) {
		try {
			PseudoInstruction instruction = disassembler.disassemble(address);
			return instruction == null ? null : instruction.getFlowType();
		}
		catch (Exception undecodable) {
			return null;
		}
	}

	private byte[] toBytes(long value, int size) {
		return Utils.longToBytes(value, size, language.isBigEndian());
	}
}
