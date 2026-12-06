package m32r.analysis;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Marks functions that do not start at a word boundary.
 *
 * <p>Compilers for this processor align functions to a word, so a function at a half-word address
 * is most often a start that was placed one instruction off. It is marked and left as it is.
 */
public final class FunctionAlignmentAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "M32R Function Alignment";
	private static final String DESCRIPTION =
		"Sets a warning bookmark on every function that starts at a half-word address.";
	private static final String PROCESSOR_NAME = "m32r";

	private static final String BOOKMARK_CATEGORY = "Function Alignment";
	private static final String BOOKMARK_COMMENT = "Function starts at a half-word address";
	private static final int WORD_SIZE = 4;

	public FunctionAlignmentAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.FUNCTION_ANALYZER);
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
		for (Function function : program.getFunctionManager().getFunctions(set, true)) {
			monitor.checkCancelled();
			if (function.getEntryPoint().getOffset() % WORD_SIZE != 0) {
				program.getBookmarkManager()
						.setBookmark(function.getEntryPoint(), BookmarkType.WARNING, BOOKMARK_CATEGORY,
							BOOKMARK_COMMENT);
			}
		}
		return true;
	}
}
