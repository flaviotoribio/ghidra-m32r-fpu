// Dumps the analysis result of the current program for the regression harness.
// Script arguments: <output directory> [nodecomp]
//@category M32R
import java.io.File;
import java.io.IOException;
import java.io.PrintWriter;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.ProgramContext;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.exception.CancelledException;

public class HarnessDump extends GhidraScript {

	private static final String SKIP_DECOMPILER_ARGUMENT = "nodecomp";
	private static final int DECOMPILE_TIMEOUT_SECONDS = 60;
	private static final int ERROR_CONTEXT_BYTES = 4;
	private static final String FP_BASE_FIELD = "fp_base";
	private static final String FP_BASE_VALID_FIELD = "fp_base_valid";
	private static final String NO_FP_BASE = "-";

	private File outputDirectory;
	private Listing listing;

	private long functionCount;
	private long instructionCount;
	private long codeBytes;
	private long orphanInstructionCount;
	private long orphanCodeBytes;
	private long decompileFailureCount;

	@Override
	public void run() throws Exception {
		String[] arguments = getScriptArgs();
		if (arguments.length < 1) {
			throw new IllegalArgumentException(
				"usage: HarnessDump.java <output directory> [" + SKIP_DECOMPILER_ARGUMENT + "]");
		}
		boolean decompile =
			arguments.length < 2 || !arguments[1].equals(SKIP_DECOMPILER_ARGUMENT);

		outputDirectory = new File(arguments[0]);
		outputDirectory.mkdirs();
		listing = currentProgram.getListing();

		writeDisassembly();
		writeFunctionList();
		writePointerList();
		writeErrorBookmarks();
		if (decompile) {
			writeDecompiledFunctions();
		}
		writeSummary(decompile);
	}

	private PrintWriter createOutputFile(String name) throws IOException {
		return new PrintWriter(new File(outputDirectory, name), StandardCharsets.UTF_8);
	}

	private void writeDisassembly() throws IOException, MemoryAccessException {
		try (PrintWriter disassembly = createOutputFile("disasm.txt");
				PrintWriter pcode = createOutputFile("pcode.txt")) {
			for (Instruction instruction : listing.getInstructions(true)) {
				countInstruction(instruction);
				disassembly.printf("%s  %-8s  %s%n", instruction.getAddress(),
					PcodeText.toHex(instruction.getBytes()), instruction);
				pcode.println(PcodeText.describe(instruction));
			}
		}
	}

	private void countInstruction(Instruction instruction) {
		instructionCount++;
		codeBytes += instruction.getLength();
		if (getFunctionContaining(instruction.getAddress()) == null) {
			orphanInstructionCount++;
			orphanCodeBytes += instruction.getLength();
		}
	}

	private void writeFunctionList() throws IOException {
		try (PrintWriter out = createOutputFile("funcs.txt")) {
			for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
				functionCount++;
				out.printf("%s  %6d  %s%n", function.getEntryPoint(),
					function.getBody().getNumAddresses(), function.getName());
			}
		}
	}

	private void writePointerList() throws IOException {
		try (PrintWriter out = createOutputFile("pointers.txt")) {
			for (Data data : listing.getDefinedData(true)) {
				if (data.isPointer()) {
					out.printf("%s  %s%n", data.getAddress(), data.getValue());
				}
			}
		}
	}

	private void writeErrorBookmarks() throws IOException {
		try (PrintWriter out = createOutputFile("errors.txt")) {
			var bookmarks =
				currentProgram.getBookmarkManager().getBookmarksIterator(BookmarkType.ERROR);
			while (bookmarks.hasNext()) {
				Bookmark bookmark = bookmarks.next();
				out.printf("%s  %s  %s  %s%n", bookmark.getAddress(),
					readBytesAsHex(bookmark.getAddress()), bookmark.getCategory(),
					bookmark.getComment());
			}
		}
	}

	private String readBytesAsHex(Address address) {
		StringBuilder hex = new StringBuilder();
		for (int offset = 0; offset < ERROR_CONTEXT_BYTES; offset++) {
			try {
				hex.append(String.format("%02x", getByte(address.add(offset)) & 0xff));
			}
			catch (Exception unreadable) {
				hex.append("??");
			}
		}
		return hex.toString();
	}

	private void writeDecompiledFunctions() throws IOException {
		DecompInterface decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		try (PrintWriter out = createOutputFile("decomp.c")) {
			for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
				if (monitor.isCancelled()) {
					break;
				}
				out.printf("// ==== %s @ %s%n", function.getName(), function.getEntryPoint());
				writeDecompiledFunction(decompiler, function, out);
			}
		}
		finally {
			decompiler.dispose();
		}
	}

	private void writeDecompiledFunction(DecompInterface decompiler, Function function,
			PrintWriter out) {
		DecompileResults results =
			decompiler.decompileFunction(function, DECOMPILE_TIMEOUT_SECONDS, monitor);
		if (results.decompileCompleted() && results.getDecompiledFunction() != null) {
			out.print(results.getDecompiledFunction().getC());
			return;
		}
		decompileFailureCount++;
		out.printf("// DECOMPILE FAILED: %s%n", results.getErrorMessage());
	}

	private void writeSummary(boolean decompiled) throws IOException, CancelledException {
		try (PrintWriter out = createOutputFile("summary.txt")) {
			writeSummaryLine(out, "language", currentProgram.getLanguageID());
			writeSummaryLine(out, "compiler",
				currentProgram.getCompilerSpec().getCompilerSpecID());
			writeSummaryLine(out, "fp_base", describeFpBase());
			writeSummaryLine(out, "functions", functionCount);
			writeSummaryLine(out, "instructions", instructionCount);
			writeSummaryLine(out, "code_bytes", codeBytes);
			writeSummaryLine(out, "orphan_instructions", orphanInstructionCount);
			writeSummaryLine(out, "orphan_code_bytes", orphanCodeBytes);
			writeSummaryLine(out, "defined_data", countDefinedData());
			writeSummaryLine(out, "undefined_bytes", countUndefinedBytes());
			writeSummaryLine(out, "error_bookmarks",
				currentProgram.getBookmarkManager().getBookmarkCount(BookmarkType.ERROR));
			writeSummaryLine(out, "reference_targets",
				currentProgram.getReferenceManager().getReferenceDestinationCount());
			writeSummaryLine(out, "decompile_failures",
				decompiled ? decompileFailureCount : "skipped");
		}
	}

	/** The FP base the program was disassembled with, in hexadecimal, or "-" if it has none. */
	private String describeFpBase() {
		Register base = currentProgram.getRegister(FP_BASE_FIELD);
		Register valid = currentProgram.getRegister(FP_BASE_VALID_FIELD);
		if (base == null || valid == null) {
			return NO_FP_BASE;
		}
		ProgramContext context = currentProgram.getProgramContext();
		Address anyAddress = currentProgram.getMinAddress();
		BigInteger isValid = context.getValue(valid, anyAddress, false);
		BigInteger value = context.getValue(base, anyAddress, false);
		if (isValid == null || value == null || isValid.signum() == 0) {
			return NO_FP_BASE;
		}
		return value.toString(16);
	}

	private static void writeSummaryLine(PrintWriter out, String key, Object value) {
		out.printf("%-19s %s%n", key, value);
	}

	private long countDefinedData() {
		long count = 0;
		for (Data ignored : listing.getDefinedData(true)) {
			count++;
		}
		return count;
	}

	private long countUndefinedBytes() throws CancelledException {
		long count = 0;
		for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
			if (!block.isInitialized()) {
				continue;
			}
			AddressSet blockRange = new AddressSet(block.getStart(), block.getEnd());
			count += listing.getUndefinedRanges(blockRange, true, monitor).getNumAddresses();
		}
		return count;
	}
}
