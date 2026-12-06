package m32r.analysis;

import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Finds the branch veneers nothing refers to.
 *
 * <p>A veneer is a single 32-bit {@code BRA} to a function, and veneers come in rows: a table of
 * entry points at a fixed place. Analysis finds the ones that are called. The rest are words that
 * could as well be data, so one is taken only if it branches to the start of a known function and
 * stands next to another veneer or 32-bit {@code BRA}.
 */
public final class BranchVeneerAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "M32R Branch Veneers";
	private static final String DESCRIPTION =
		"Creates the uncalled entries of tables of branches to functions.";
	private static final String PROCESSOR_NAME = "m32r";

	private static final String BRANCH_MNEMONIC = "BRA";
	private static final int LONG_BRANCH_OPCODE = 0xFF;
	private static final int ERASED_WORD = 0xFFFFFFFF;
	private static final int WORD_SIZE = UndefinedWords.WORD_SIZE;

	public BranchVeneerAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
		setPriority(AnalysisPriority.DATA_TYPE_PROPOGATION.after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return PROCESSOR_NAME.equals(program.getLanguage().getProcessor().toString());
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		Set<Address> candidates = branchesToFunctions(program, monitor);
		boolean createdAny = false;
		for (Address candidate : candidates) {
			monitor.checkCancelled();
			if (hasBranchBeside(program, candidates, candidate)) {
				createdAny |= createVeneer(program, candidate, monitor);
			}
		}
		return createdAny;
	}

	private static Set<Address> branchesToFunctions(Program program, TaskMonitor monitor)
			throws CancelledException {
		Set<Address> candidates = new TreeSet<>();
		for (Map.Entry<Address, Integer> word : UndefinedWords.read(program, monitor).entrySet()) {
			Address target = branchTarget(word.getKey(), word.getValue());
			if (target != null && program.getFunctionManager().getFunctionAt(target) != null) {
				candidates.add(word.getKey());
			}
		}
		return candidates;
	}

	/** The target if the word is a 32-bit BRA: opcode FF and a displacement in words. */
	private static Address branchTarget(Address address, int word) {
		if (word >>> 24 != LONG_BRANCH_OPCODE || word == ERASED_WORD) {
			return null;
		}
		long displacementInWords = (word << 8) >> 8;
		try {
			return address.addNoWrap(displacementInWords * WORD_SIZE);
		}
		catch (AddressOverflowException outside) {
			return null;
		}
	}

	private static boolean hasBranchBeside(Program program, Set<Address> candidates,
			Address candidate) {
		return isBranch(program, candidates, candidate.subtractWrap(WORD_SIZE)) ||
			isBranch(program, candidates, candidate.addWrap(WORD_SIZE));
	}

	private static boolean isBranch(Program program, Set<Address> candidates, Address address) {
		if (candidates.contains(address)) {
			return true;
		}
		Instruction instruction = program.getListing().getInstructionAt(address);
		return instruction != null && instruction.getLength() == WORD_SIZE &&
			BRANCH_MNEMONIC.equals(instruction.getMnemonicString());
	}

	private static boolean createVeneer(Program program, Address address, TaskMonitor monitor) {
		return new DisassembleCommand(address, null, true).applyTo(program, monitor) &&
			new CreateFunctionCmd(address).applyTo(program, monitor);
	}
}
