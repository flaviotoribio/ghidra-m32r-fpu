package m32r.analysis;

import java.util.HashMap;
import java.util.Map;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.DataUtilities.ClearDataMode;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.lang.Language;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

/**
 * Finds the interrupt handlers of a program.
 *
 * <p>The processor enters every external interrupt through one vector. The handler there reads
 * the address of a table entry from the interrupt controller and reaches the handler of the
 * interrupt source from it, directly or through further tables. This analyzer runs that handler
 * in the emulator once per table entry, so it finds the handlers whatever the handler does to
 * reach them.
 */
public final class InterruptVectorAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "M32R Interrupt Vectors";
	private static final String DESCRIPTION =
		"Follows the external interrupt handler for every interrupt source and creates the " +
			"handler functions and the pointer tables that lead to them.";

	static final String VECTOR_REGISTER_PROPERTY = "icuVectorRegister";
	static final String TABLE_START_PROPERTY = "icuVectorTableStart";
	static final String TABLE_END_PROPERTY = "icuVectorTableEnd";

	private static final String SOURCE_LABEL_PREFIX = "icu_";
	private static final String HANDLER_PREFIX = "isr_";
	private static final String SHARED_HANDLER_NAME = HANDLER_PREFIX + "unused";
	private static final String RESTART_NAME = "restart";
	private static final int ENTRY_SIZE = 4;
	private static final int SOURCES_SHARING_AN_UNUSED_HANDLER = 3;
	private static final int MAXIMUM_TABLE_LEVELS = 4;

	public InterruptVectorAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
		setPriority(AnalysisPriority.BLOCK_ANALYSIS.before());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		Language language = program.getLanguage();
		return language.hasProperty(VECTOR_REGISTER_PROPERTY) &&
			language.hasProperty(TABLE_START_PROPERTY) && language.hasProperty(TABLE_END_PROPERTY);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		Address vectorRegister = addressProperty(program, VECTOR_REGISTER_PROPERTY);
		Address tableStart = addressProperty(program, TABLE_START_PROPERTY);
		Address tableEnd = addressProperty(program, TABLE_END_PROPERTY);
		if (!program.getMemory().contains(tableStart, tableEnd)) {
			return false;
		}

		InterruptDispatchEmulation emulation =
			new InterruptDispatchEmulation(program, vectorRegister);
		Map<Address, Address> handlerByEntry = new HashMap<>();
		for (Address entry = tableStart; entry.compareTo(tableEnd) < 0; entry = entry.add(ENTRY_SIZE)) {
			monitor.checkCancelled();
			Address handler = emulation.findHandler(entry);
			if (handler != null && isCodeAddress(program, handler)) {
				handlerByEntry.put(entry, handler);
			}
		}
		if (handlerByEntry.isEmpty()) {
			typeRemainingEntries(program, tableStart, tableEnd, monitor);
			log.appendMsg(NAME, "the external interrupt handler leads to no interrupt handler");
			return false;
		}

		Map<Address, Integer> entriesPerHandler = countEntriesPerHandler(handlerByEntry);
		ResetPath resetPath = new ResetPath(program, monitor);
		Map<Address, String> sharedNames = new HashMap<>();
		for (Map.Entry<Address, Address> found : handlerByEntry.entrySet()) {
			Address entry = found.getKey();
			Address handler = found.getValue();
			boolean shared = entriesPerHandler.get(handler) >= SOURCES_SHARING_AN_UNUSED_HANDLER;
			String name = HANDLER_PREFIX + sourceName(program, entry);
			if (shared) {
				name = sharedNames.get(handler);
				if (name == null) {
					name = sharedHandlerName(resetPath, handler, monitor);
					sharedNames.put(handler, name);
				}
			}
			createHandler(program, handler, name, monitor);
			createPointerChain(program, entry, handler);
		}
		typeRemainingEntries(program, tableStart, tableEnd, monitor);
		return true;
	}

	/**
	 * An entry no handler was found through is still data. Left untyped it would be
	 * disassembled, because it has a label. It is not typed as a pointer: a pointer makes a
	 * reference, and Ghidra disassembles what a reference from a vector table leads to.
	 */
	private static void typeRemainingEntries(Program program, Address tableStart,
			Address tableEnd, TaskMonitor monitor) throws CancelledException {
		for (Address entry = tableStart; entry.compareTo(tableEnd) < 0; entry = entry.add(ENTRY_SIZE)) {
			monitor.checkCancelled();
			if (program.getListing().getDefinedDataAt(entry) == null) {
				createData(program, entry, DWordDataType.dataType);
			}
		}
	}

	/**
	 * Sources that are not used share one handler. In some programs it is the start-up code or a
	 * jump to it, so that an unexpected interrupt restarts the program; that code is not named
	 * as a handler.
	 */
	private static String sharedHandlerName(ResetPath resetPath, Address handler,
			TaskMonitor monitor) throws CancelledException {
		return resetPath.isJoinedFrom(handler, monitor) ? RESTART_NAME : SHARED_HANDLER_NAME;
	}

	private static Address addressProperty(Program program, String key) {
		long offset = Long.decode(program.getLanguage().getProperty(key));
		return program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
	}

	private static Map<Address, Integer> countEntriesPerHandler(Map<Address, Address> handlerByEntry) {
		Map<Address, Integer> counts = new HashMap<>();
		for (Address handler : handlerByEntry.values()) {
			counts.merge(handler, 1, Integer::sum);
		}
		return counts;
	}

	private static boolean isCodeAddress(Program program, Address address) {
		MemoryBlock block = program.getMemory().getBlock(address);
		return block != null && block.isInitialized() && address.getOffset() % 2 == 0;
	}

	/** The name of an interrupt source: the label of its table entry, without its prefix. */
	private static String sourceName(Program program, Address entry) {
		Symbol label = program.getSymbolTable().getPrimarySymbol(entry);
		if (label == null || label.getSource() == SourceType.DEFAULT) {
			return "vector_" + entry;
		}
		String name = label.getName();
		return name.startsWith(SOURCE_LABEL_PREFIX) ? name.substring(SOURCE_LABEL_PREFIX.length()) : name;
	}

	private static void createHandler(Program program, Address handler, String name,
			TaskMonitor monitor) {
		SymbolTable symbols = program.getSymbolTable();
		try {
			if (symbols.getGlobalSymbol(name, handler) == null) {
				symbols.createLabel(handler, name, SourceType.ANALYSIS);
			}
		}
		catch (InvalidInputException invalidName) {
			// The handler keeps its default name.
		}
		symbols.addExternalEntryPoint(handler);
		new DisassembleCommand(handler, null, true).applyTo(program, monitor);
		new CreateFunctionCmd(handler).applyTo(program, monitor);
	}

	/** Types as pointers the table entry and every further table slot that leads to the handler. */
	private static void createPointerChain(Program program, Address entry, Address handler) {
		Address slot = entry;
		for (int level = 0; level < MAXIMUM_TABLE_LEVELS; level++) {
			Address target = readPointer(program, slot);
			if (target == null) {
				return;
			}
			createPointer(program, slot);
			if (target.equals(handler)) {
				return;
			}
			slot = target;
		}
	}

	private static Address readPointer(Program program, Address slot) {
		Memory memory = program.getMemory();
		MemoryBlock block = memory.getBlock(slot);
		if (block == null || !block.isInitialized()) {
			return null;
		}
		try {
			long value = memory.getInt(slot) & 0xFFFFFFFFL;
			return slot.getNewAddress(value);
		}
		catch (MemoryAccessException | RuntimeException unreadable) {
			return null;
		}
	}

	private static void createPointer(Program program, Address slot) {
		createData(program, slot, PointerDataType.dataType);
	}

	private static void createData(Program program, Address slot, DataType type) {
		try {
			DataUtilities.createData(program, slot, type, ENTRY_SIZE,
				ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
		}
		catch (CodeUnitInsertionException occupied) {
			// Something else is already defined there; leave it.
		}
	}
}
