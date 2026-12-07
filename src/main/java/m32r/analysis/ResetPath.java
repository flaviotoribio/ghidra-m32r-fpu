package m32r.analysis;

import java.util.HashSet;
import java.util.Set;

import ghidra.pcode.emu.PcodeThread;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.FlowType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * The instructions the start-up code of a program runs first, found by running it from the reset
 * vector in the emulator. It tells whether other code leads back into the start-up code.
 */
final class ResetPath {

	private static final long RESET_VECTOR = 0x0;
	private static final int RESET_STEPS = 5000;
	private static final int STEPS_TO_JOIN = 8;

	private final Program program;
	private final Set<Address> addresses;

	ResetPath(Program program, TaskMonitor monitor) throws CancelledException {
		this.program = program;
		Address resetVector =
			program.getAddressFactory().getDefaultAddressSpace().getAddress(RESET_VECTOR);
		this.addresses = program.getMemory().contains(resetVector)
				? run(resetVector, RESET_STEPS, monitor)
				: Set.of();
	}

	/** True if the code at an address is start-up code, or gets there within a few instructions. */
	boolean isJoinedFrom(Address start, TaskMonitor monitor) throws CancelledException {
		for (Address address : run(start, STEPS_TO_JOIN, monitor)) {
			if (addresses.contains(address)) {
				return true;
			}
		}
		return false;
	}

	private Set<Address> run(Address start, int steps, TaskMonitor monitor)
			throws CancelledException {
		Set<Address> visited = new HashSet<>();
		try {
			ProgramImageEmulator emulator = new ProgramImageEmulator(program);
			PcodeThread<byte[]> thread = emulator.startThread(start);
			for (int step = 0; step < steps; step++) {
				monitor.checkCancelled();
				FlowType flow = emulator.flowAt(thread.getCounter());
				if (flow == null) {
					break;
				}
				visited.add(thread.getCounter());
				if (flow.isTerminal()) {
					break;
				}
				thread.stepInstruction();
			}
		}
		catch (RuntimeException emulationFailed) {
			// What ran until then is still part of the path.
		}
		return visited;
	}
}
