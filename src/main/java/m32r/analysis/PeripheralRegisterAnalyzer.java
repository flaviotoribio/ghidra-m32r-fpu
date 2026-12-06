package m32r.analysis;

import java.util.Map;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.DataUtilities.ClearDataMode;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.lang.AddressLabelInfo;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Defines the special function registers of the language as data of their size.
 *
 * Ghidra labels the registers a processor spec lists but leaves them undefined. Typed, each
 * shows as one item in the listing and the decompiler reads and writes it at its real width.
 */
public final class PeripheralRegisterAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "M32R Peripheral Registers";
	private static final String DESCRIPTION =
		"Defines the special function registers named by the language as byte, word and " +
			"double word data.";
	private static final String PROCESSOR_NAME = "m32r";

	private static final Map<Integer, DataType> DATA_TYPE_BY_SIZE =
		Map.of(1, ByteDataType.dataType, 2, WordDataType.dataType, 4, DWordDataType.dataType);

	public PeripheralRegisterAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
		setPriority(AnalysisPriority.BLOCK_ANALYSIS.before());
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
		boolean definedAny = false;
		for (AddressLabelInfo symbol : program.getLanguage().getDefaultSymbols()) {
			monitor.checkCancelled();
			DataType dataType = DATA_TYPE_BY_SIZE.get(symbol.getByteSize());
			if (dataType != null && isPeripheralRegister(program, symbol)) {
				definedAny |= defineData(program, symbol, dataType);
			}
		}
		return definedAny;
	}

	/** Registers live in memory without contents; symbols in the program image are code or tables. */
	private static boolean isPeripheralRegister(Program program, AddressLabelInfo symbol) {
		MemoryBlock block = program.getMemory().getBlock(symbol.getAddress());
		return block != null && !block.isInitialized();
	}

	/**
	 * A register named again inside a wider one stays a label: the wider one comes first and the
	 * location is then taken.
	 */
	private static boolean defineData(Program program, AddressLabelInfo symbol, DataType dataType) {
		try {
			DataUtilities.createData(program, symbol.getAddress(), dataType, dataType.getLength(),
				ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
			return true;
		}
		catch (CodeUnitInsertionException occupied) {
			return false;
		}
	}
}
