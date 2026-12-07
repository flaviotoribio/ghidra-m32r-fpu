package m32r.analysis;

import java.util.EnumMap;
import java.util.Map;
import java.util.OptionalLong;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.ContextChangeException;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import m32r.program.BaseAssignments;
import m32r.program.BaseRegister;
import m32r.program.FixedBase;
import m32r.program.ModuleLanguage;

/**
 * Finds the registers a program keeps a fixed data base address in and tells the language about
 * them, so that operands relative to such a register are shown and resolved as absolute
 * addresses.
 *
 * <p>The analyzer must run before anything is disassembled, because a base is part of how an
 * instruction is decoded. How a register is judged is described in {@link FixedBaseFinder}.
 */
public final class FixedBaseAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "M32R Fixed Base Registers";
	private static final String DESCRIPTION =
		"Finds the registers that hold one data base address for the whole run of the program " +
			"(FP, R12 or R11) and shows operands relative to them as absolute addresses.";

	private static final String FIND = "auto";
	private static final String NOT_A_BASE = "disabled";
	private static final String OPTION_DESCRIPTION =
		"\"" + FIND + "\" finds out whether the register is a fixed base and which address " +
			"it holds. \"" + NOT_A_BASE + "\" never treats it as one. An address in " +
			"hexadecimal sets the base.";
	private static final String CHANGE_SCRIPT = "SetFixedBase";

	private final Map<BaseRegister, String> options = new EnumMap<>(BaseRegister.class);

	public FixedBaseAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
		setPriority(AnalysisPriority.FORMAT_ANALYSIS);
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
		for (BaseRegister register : BaseRegister.values()) {
			options.put(register, FIND);
		}
	}

	@Override
	public boolean canAnalyze(Program program) {
		return ModuleLanguage.isUsedBy(program) && FixedBase.isSupported(program);
	}

	@Override
	public void registerOptions(Options analyzerOptions, Program program) {
		for (BaseRegister register : BaseRegister.values()) {
			analyzerOptions.registerOption(register.displayName(), options.get(register), null,
				OPTION_DESCRIPTION);
		}
	}

	@Override
	public void optionsChanged(Options analyzerOptions, Program program) {
		for (BaseRegister register : BaseRegister.values()) {
			options.put(register,
				analyzerOptions.getString(register.displayName(), options.get(register)).trim());
		}
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		Map<BaseRegister, Long> wanted;
		try {
			wanted = wantedBases(program, monitor);
		}
		catch (IllegalArgumentException badOption) {
			log.appendMsg(NAME, badOption.getMessage());
			return false;
		}
		Map<BaseRegister, Long> current = FixedBase.get(program);
		wanted.entrySet().removeIf(base -> base.getValue().equals(current.get(base.getKey())));
		if (wanted.isEmpty()) {
			return false;
		}
		if (FixedBase.hasInstructions(program)) {
			reportBasesNotSet(program, wanted, current, log);
			return false;
		}
		try {
			FixedBase.setBeforeDisassembly(program, wanted);
		}
		catch (ContextChangeException alreadyDisassembled) {
			log.appendMsg(NAME, "a base cannot be changed where instructions already exist");
			return false;
		}
		return true;
	}

	/** The bases the options ask for: those given, and those found for the registers left to it. */
	private Map<BaseRegister, Long> wantedBases(Program program, TaskMonitor monitor)
			throws CancelledException {
		Map<BaseRegister, Long> wanted = new EnumMap<>(BaseRegister.class);
		Map<BaseRegister, FixedBaseFinder.Finding> findings = null;
		for (BaseRegister register : BaseRegister.values()) {
			String option = options.get(register);
			if (option.equalsIgnoreCase(NOT_A_BASE)) {
				continue;
			}
			if (!option.isEmpty() && !option.equalsIgnoreCase(FIND)) {
				OptionalLong given = BaseAssignments.parseAddress(option);
				given.ifPresent(base -> wanted.put(register, base));
				continue;
			}
			if (findings == null) {
				findings = FixedBaseFinder.find(program, program.getLanguage(), monitor);
			}
			FixedBaseFinder.Finding finding = findings.get(register);
			// Not a problem, so it goes to the application log and not to the analysis summary.
			Msg.info(this, NAME + ": " + finding + " in " + program.getName());
			if (finding.base() != null) {
				wanted.put(register, finding.base());
			}
		}
		return wanted;
	}

	/**
	 * A base the program already has was chosen by its user, so a different one that was only
	 * found is not reported; one that was asked for in the options is.
	 */
	private void reportBasesNotSet(Program program, Map<BaseRegister, Long> wanted,
			Map<BaseRegister, Long> current, MessageLog log) {
		for (Map.Entry<BaseRegister, Long> base : wanted.entrySet()) {
			BaseRegister register = base.getKey();
			boolean askedFor = !options.get(register).equalsIgnoreCase(FIND);
			if (!current.containsKey(register) || askedFor) {
				log.appendMsg(NAME, String.format(
					"the program already has instructions; set %s base 0x%08X with the %s script",
					register.displayName(), base.getValue(), CHANGE_SCRIPT));
			}
		}
	}
}
