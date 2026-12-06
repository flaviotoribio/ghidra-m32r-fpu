package m32r.analysis;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import m32r.program.ModuleLanguage;

/**
 * Undoes functions that analysis made out of constants.
 *
 * <p>A compiler may place constants, floating-point values for instance, right after the function
 * that uses them. Some of them decode as instructions and, coming after a return, are taken for a
 * function. Such a function is recognised by how it is used: nothing calls or jumps to it, and the
 * function before it reads memory at its first address.
 */
public final class LiteralPoolAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "M32R Literal Pools";
	private static final String DESCRIPTION =
		"Removes functions found by analysis on constants that the function before them reads.";

	private static final String BOOKMARK_CATEGORY = "Literal Pool";
	private static final String BOOKMARK_COMMENT =
		"Function removed: the function before it reads this address as data";

	public LiteralPoolAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.FUNCTION_ANALYZER);
		setPriority(AnalysisPriority.DATA_TYPE_PROPOGATION.after().after());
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
		FunctionManager functions = program.getFunctionManager();
		boolean removedAny = false;
		for (Function function : functions.getFunctions(set, true)) {
			monitor.checkCancelled();
			if (isFoundByAnalysis(function) && !wasRemovedBefore(program, function) &&
				isReadOnlyByFunctionBefore(program, function)) {
				Address entry = function.getEntryPoint();
				AddressRange firstRange = function.getBody().getRangeContaining(entry);
				functions.removeFunction(entry);
				program.getListing()
						.clearCodeUnits(firstRange.getMinAddress(), firstRange.getMaxAddress(), false);
				program.getBookmarkManager()
						.setBookmark(entry, BookmarkType.ANALYSIS, BOOKMARK_CATEGORY, BOOKMARK_COMMENT);
				removedAny = true;
			}
		}
		return removedAny;
	}

	/**
	 * A function nobody named looks the same whether analysis or the user created it. The removal
	 * leaves a bookmark, and a function that is there again at a bookmarked address was created
	 * by the user, who gets the last word.
	 */
	private static boolean wasRemovedBefore(Program program, Function function) {
		return program.getBookmarkManager()
				.getBookmark(function.getEntryPoint(), BookmarkType.ANALYSIS, BOOKMARK_CATEGORY) != null;
	}

	private static boolean isFoundByAnalysis(Function function) {
		SourceType source = function.getSymbol().getSource();
		return source == SourceType.DEFAULT || source == SourceType.ANALYSIS;
	}

	private static boolean isReadOnlyByFunctionBefore(Program program, Function function) {
		Function functionBefore = functionBefore(program, function);
		boolean readByFunctionBefore = false;
		for (Reference reference : program.getReferenceManager()
				.getReferencesTo(function.getEntryPoint())) {
			if (reference.getReferenceType().isFlow()) {
				return false;
			}
			readByFunctionBefore |= reference.getReferenceType().isRead() &&
				functionBefore != null && functionBefore.getBody().contains(reference.getFromAddress());
		}
		return readByFunctionBefore;
	}

	private static Function functionBefore(Program program, Function function) {
		Address before = function.getEntryPoint().previous();
		if (before == null) {
			return null;
		}
		var functionsBackward = program.getFunctionManager().getFunctions(before, false);
		return functionsBackward.hasNext() ? functionsBackward.next() : null;
	}
}
