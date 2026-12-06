package m32r.analysis;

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
import m32r.program.FpBase;
import m32r.program.ModuleLanguage;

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

	private static final String BASE_OPTION = "Base address";
	private static final String BASE_OPTION_DESCRIPTION =
		"The address FP holds, in hexadecimal. Leave empty to find it from the start-up code.";

	private static final int HEXADECIMAL = 16;
	private static final String HEXADECIMAL_PREFIX = "0x";
	private static final String CHANGE_SCRIPT = "SetFpBase";

	private String baseOption = "";

	public FpBaseAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
		setPriority(AnalysisPriority.FORMAT_ANALYSIS);
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return ModuleLanguage.isUsedBy(program) && FpBase.isSupported(program);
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
		Long base;
		try {
			base = baseOption.isBlank() ? FpBaseFinder.find(program, program.getLanguage(), monitor) : parseBaseOption();
		}
		catch (NumberFormatException notHexadecimal) {
			log.appendMsg(NAME, "the base address option is not a hexadecimal number: " + baseOption);
			return false;
		}
		OptionalLong current = FpBase.get(program);
		if (base == null || (current.isPresent() && current.getAsLong() == base)) {
			return false;
		}
		if (FpBase.hasInstructions(program)) {
			// A base the program already has was chosen by its user; only report what they can act on.
			if (current.isEmpty() || !baseOption.isBlank()) {
				log.appendMsg(NAME, String.format(
					"the program already has instructions; set FP base 0x%08X with the %s script",
					base, CHANGE_SCRIPT));
			}
			return false;
		}
		try {
			FpBase.setBeforeDisassembly(program, base);
		}
		catch (ContextChangeException alreadyDisassembled) {
			log.appendMsg(NAME, "the FP base cannot be changed where instructions already exist");
			return false;
		}
		// Not a problem, so it goes to the application log and not to the analysis summary dialog.
		Msg.info(this, String.format("%s: FP base 0x%08X in %s", NAME, base, program.getName()));
		return true;
	}

	private Long parseBaseOption() {
		String digits = baseOption.trim();
		if (digits.regionMatches(true, 0, HEXADECIMAL_PREFIX, 0, HEXADECIMAL_PREFIX.length())) {
			digits = digits.substring(HEXADECIMAL_PREFIX.length());
		}
		return Long.parseUnsignedLong(digits, HEXADECIMAL);
	}
}
