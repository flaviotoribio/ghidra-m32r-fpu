package m32r.analysis;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.DataUtilities.ClearDataMode;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import m32r.program.ModuleLanguage;

/**
 * Keeps erased entry points from being disassembled.
 *
 * <p>The processor specification marks the exception vectors as entry points. In an image that
 * does not use one, the vector holds erased flash, which decodes as a branch to the word before
 * it. Such a vector is typed as data and is no longer an entry point.
 */
public final class ErasedVectorAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "M32R Erased Vectors";
	private static final String DESCRIPTION =
		"Types entry points that hold erased flash as data, so that they are not disassembled.";
	private static final int ERASED_WORD = 0xFFFFFFFF;
	private static final int WORD_SIZE = 4;

	public ErasedVectorAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
		setPriority(AnalysisPriority.BLOCK_ANALYSIS.before());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return ModuleLanguage.isUsedBy(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		SymbolTable symbols = program.getSymbolTable();
		boolean typedAny = false;
		for (Address entryPoint : symbols.getExternalEntryPointIterator()) {
			monitor.checkCancelled();
			if (set.contains(entryPoint) && isErased(program, entryPoint) &&
				typeAsData(program, entryPoint)) {
				symbols.removeExternalEntryPoint(entryPoint);
				typedAny = true;
			}
		}
		return typedAny;
	}

	private static boolean isErased(Program program, Address address) {
		try {
			return program.getListing().getInstructionAt(address) == null &&
				program.getMemory().getInt(address) == ERASED_WORD;
		}
		catch (MemoryAccessException unreadable) {
			return false;
		}
	}

	private static boolean typeAsData(Program program, Address address) {
		try {
			DataUtilities.createData(program, address, DWordDataType.dataType, WORD_SIZE,
				ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
			return true;
		}
		catch (CodeUnitInsertionException occupied) {
			return false;
		}
	}
}
