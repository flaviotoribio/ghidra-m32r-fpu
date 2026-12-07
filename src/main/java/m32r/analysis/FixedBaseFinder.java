package m32r.analysis;

import java.util.EnumMap;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import ghidra.pcode.emu.PcodeThread;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.FlowType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import m32r.program.BaseRegister;

/**
 * Finds the registers a program keeps a fixed data base address in.
 *
 * <p>A compiler that is told to use a register as a base never uses it for anything else. Three
 * things then hold, and a register is taken as a base only when all of them do:
 * <ul>
 * <li>functions do not save it, while they save the other registers of its kind all the time;
 * <li>a large share of the memory accesses with a displacement go through it;
 * <li>it holds one known data address: the start-up code, run in the emulator, leaves that
 * address in it, or, where the image has no start-up code, it is the only data address the
 * code loads into it.
 * </ul>
 */
public final class FixedBaseFinder {

	private static final long RESET_VECTOR = 0x0;
	private static final int MAXIMUM_STEPS = 5000;
	// A base register is still saved where every register is, as on entry of an interrupt.
	private static final int PUSHES_ALWAYS_ACCEPTED = 2;
	private static final int MOST_PUSHES_PER_ACCEPTED_PUSH = 200;
	private static final int ALL_ACCESSES_PER_REQUIRED_ACCESS = 20;

	/** What was found for one register: its base, or null, and why. */
	public record Finding(BaseRegister register, Long base, String reason) {

		@Override
		public String toString() {
			String result = base != null ? String.format("base 0x%08X", base) : "no fixed base";
			return register.displayName() + ": " + result + " (" + reason + ")";
		}
	}

	private FixedBaseFinder() {
	}

	/**
	 * Returns a finding for each register that can be a base.
	 *
	 * @param language the language to run the start-up code with: that of the program, or the
	 *            language of this module the program is about to be moved to
	 */
	public static Map<BaseRegister, Finding> find(Program program, Language language,
			TaskMonitor monitor) throws CancelledException {
		BaseRegisterUse use = BaseRegisterUse.scan(program, monitor);
		Map<BaseRegister, Long> startupValues = runStartupCode(program, language, monitor);
		Map<BaseRegister, Finding> findings = new EnumMap<>(BaseRegister.class);
		for (BaseRegister register : BaseRegister.values()) {
			findings.put(register, judge(program, register, use, startupValues.get(register)));
		}
		return findings;
	}

	/** The bases of the findings that have one. */
	public static Map<BaseRegister, Long> basesOf(Map<BaseRegister, Finding> findings) {
		Map<BaseRegister, Long> bases = new EnumMap<>(BaseRegister.class);
		findings.forEach((register, finding) -> {
			if (finding.base() != null) {
				bases.put(register, finding.base());
			}
		});
		return bases;
	}

	private static Finding judge(Program program, BaseRegister register, BaseRegisterUse use,
			Long startupValue) {
		int pushes = use.pushes(register);
		int accesses = use.accesses(register);
		String counts = String.format("saved %d times, %d of %d displacement accesses", pushes,
			accesses, use.allAccesses());
		if (pushes > PUSHES_ALWAYS_ACCEPTED &&
			(long) pushes * MOST_PUSHES_PER_ACCEPTED_PUSH > use.mostPushes()) {
			return new Finding(register, null, counts + ": functions save it");
		}
		if (accesses == 0 ||
			(long) accesses * ALL_ACCESSES_PER_REQUIRED_ACCESS < use.allAccesses()) {
			return new Finding(register, null, counts + ": too few accesses go through it");
		}
		if (startupValue != null && isDataAddress(program, startupValue)) {
			return new Finding(register, startupValue, counts + ", loaded by the start-up code");
		}
		Set<Long> dataAddresses = new TreeSet<>();
		for (long constant : use.loadedConstants(register)) {
			if (isDataAddress(program, constant)) {
				dataAddresses.add(constant);
			}
		}
		if (dataAddresses.size() == 1) {
			return new Finding(register, dataAddresses.iterator().next(),
				counts + ", the only data address the code loads into it");
		}
		return new Finding(register, null, counts + ": " + dataAddresses.size() +
			" data addresses are loaded into it; set the base by hand");
	}

	/**
	 * Runs the start-up code from the reset vector and returns what the registers hold where the
	 * run ends: at the first call, where the code stops, or after a number of steps. Some
	 * start-up code tests its memory before its first call, which takes more steps than are run.
	 */
	private static Map<BaseRegister, Long> runStartupCode(Program program, Language language,
			TaskMonitor monitor) throws CancelledException {
		Map<BaseRegister, Long> values = new EnumMap<>(BaseRegister.class);
		Address resetVector =
			program.getAddressFactory().getDefaultAddressSpace().getAddress(RESET_VECTOR);
		if (!program.getMemory().contains(resetVector)) {
			return values;
		}
		ProgramImageEmulator emulator = new ProgramImageEmulator(program, language);
		try {
			PcodeThread<byte[]> thread = emulator.startThread(resetVector);
			for (int step = 0; step < MAXIMUM_STEPS && !endsRun(emulator, thread); step++) {
				monitor.checkCancelled();
				thread.stepInstruction();
			}
			for (BaseRegister register : BaseRegister.values()) {
				Register languageRegister = language.getRegister(register.registerName());
				if (languageRegister != null) {
					values.put(register, emulator.readRegister(thread, languageRegister));
				}
			}
		}
		catch (RuntimeException emulationFailed) {
			// The start-up code tells nothing; what the code loads may still do.
			values.clear();
		}
		return values;
	}

	private static boolean endsRun(ProgramImageEmulator emulator, PcodeThread<byte[]> thread) {
		FlowType flow = emulator.flowAt(thread.getCounter());
		return flow == null || flow.isTerminal() || flow.isCall();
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
