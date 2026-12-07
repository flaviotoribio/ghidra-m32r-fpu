// Runs the emulator tests of a tests file against the language of the current program.
// Script arguments: <tests file> <report file>
//@category M32R
import java.io.PrintWriter;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import ghidra.app.script.GhidraScript;
import ghidra.pcode.emu.PcodeEmulator;
import ghidra.pcode.emu.PcodeThread;
import ghidra.pcode.exec.PcodeExecutorState;
import ghidra.pcode.exec.PcodeExecutorStatePiece.Reason;
import ghidra.pcode.utils.Utils;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;

public class InstructionTests extends GhidraScript {

	private static final long CODE_START = 0x1000;
	private static final long FP_BASE = 0x00808000;
	private static final String FP_BASE_FIELD = "fp_base";
	private static final String FP_BASE_VALID_FIELD = "fp_base_valid";
	private static final int MAXIMUM_STEPS = 16;
	private static final String COLUMN_SEPARATOR = "\t";
	private static final int HEX = 16;

	private record TestCase(String name, byte[] code, List<String> before, List<String> expected) {

		static TestCase parse(String line) {
			String[] columns = line.split(COLUMN_SEPARATOR);
			if (columns.length != 4) {
				throw new IllegalArgumentException("expected 4 tab-separated columns: " + line);
			}
			return new TestCase(columns[0], parseHexBytes(columns[1]), List.of(columns[2].split(" ")),
				List.of(columns[3].split(" ")));
		}

		private static byte[] parseHexBytes(String text) {
			String digits = text.replace(" ", "");
			byte[] bytes = new byte[digits.length() / 2];
			for (int index = 0; index < bytes.length; index++) {
				bytes[index] = (byte) Integer.parseInt(digits.substring(2 * index, 2 * index + 2), HEX);
			}
			return bytes;
		}
	}

	private Language language;
	private PcodeThread<byte[]> thread;
	private PcodeExecutorState<byte[]> state;

	@Override
	public void run() throws Exception {
		String[] arguments = getScriptArgs();
		if (arguments.length != 2) {
			throw new IllegalArgumentException("usage: InstructionTests.java <tests file> <report file>");
		}
		language = currentProgram.getLanguage();
		int failureCount = 0;
		int testCount = 0;
		try (PrintWriter report = new PrintWriter(arguments[1], StandardCharsets.UTF_8)) {
			for (String line : Files.readAllLines(Path.of(arguments[0]))) {
				if (line.isBlank() || line.startsWith("#")) {
					continue;
				}
				TestCase test = TestCase.parse(line);
				List<String> failures = runTestCatchingErrors(test);
				testCount++;
				if (failures.isEmpty()) {
					report.println("PASS " + test.name());
				}
				else {
					failureCount++;
					report.println("FAIL " + test.name() + ": " + String.join(", ", failures));
				}
			}
			report.printf("%d tests, %d failed%n", testCount, failureCount);
		}
	}

	private List<String> runTestCatchingErrors(TestCase test) {
		try {
			return runTest(test);
		}
		catch (RuntimeException error) {
			return List.of("emulation error: " + error.getMessage());
		}
	}

	private List<String> runTest(TestCase test) {
		thread = new PcodeEmulator(language).newThread();
		state = thread.getState();
		Address start = toAddr(CODE_START);
		state.setVar(start, test.code().length, false, test.code());
		for (String item : test.before()) {
			writeState(item);
		}
		thread.overrideCounter(start);
		thread.overrideContext(contextOf(test));
		runUntilOutside(start, start.add(test.code().length));
		return findMismatches(test.expected());
	}

	/** The FP base every test runs with, and the context fields the test sets itself. */
	private RegisterValue contextOf(TestCase test) {
		RegisterValue context = new RegisterValue(language.getContextBaseRegister());
		context = context.assign(language.getRegister(FP_BASE_FIELD), BigInteger.valueOf(FP_BASE));
		context = context.assign(language.getRegister(FP_BASE_VALID_FIELD), BigInteger.ONE);
		for (String item : test.before()) {
			String[] parts = item.split("=");
			if (isContextItem(parts[0])) {
				context = context.assign(language.getRegister(parts[0]), new BigInteger(parts[1], HEX));
			}
		}
		return context;
	}

	private boolean isContextItem(String location) {
		Register register = language.getRegister(location);
		return register != null && register.isProcessorContext();
	}

	private void runUntilOutside(Address start, Address end) {
		for (int step = 0; step < MAXIMUM_STEPS; step++) {
			Address current = thread.getCounter();
			if (current.compareTo(start) < 0 || current.compareTo(end) >= 0) {
				return;
			}
			thread.stepInstruction();
		}
	}

	private void writeState(String item) {
		String[] parts = item.split("=");
		BigInteger value = new BigInteger(parts[1], HEX);
		if (isContextItem(parts[0])) {
			return;
		}
		if (isMemoryItem(parts[0])) {
			int size = memorySize(parts[0]);
			state.setVar(memoryAddress(parts[0]), size, false, toBytes(value, size));
		}
		else {
			Register register = language.getRegister(parts[0]);
			state.setVar(register, toBytes(value, register.getNumBytes()));
		}
	}

	private List<String> findMismatches(List<String> expectedItems) {
		List<String> mismatches = new ArrayList<>();
		for (String item : expectedItems) {
			String[] parts = item.split("=");
			BigInteger expected = new BigInteger(parts[1], HEX);
			BigInteger actual = readState(parts[0]);
			if (!expected.equals(actual)) {
				mismatches.add(parts[0] + " is " + actual.toString(HEX).toUpperCase() + ", expected " + parts[1]);
			}
		}
		return mismatches;
	}

	private BigInteger readState(String location) {
		if (isMemoryItem(location)) {
			int size = memorySize(location);
			return toUnsigned(state.getVar(memoryAddress(location), size, false, Reason.INSPECT));
		}
		Register register = language.getRegister(location);
		if (register.equals(language.getProgramCounter())) {
			return BigInteger.valueOf(thread.getCounter().getOffset());
		}
		return toUnsigned(state.getVar(register, Reason.INSPECT));
	}

	private byte[] toBytes(BigInteger value, int size) {
		return Utils.bigIntegerToBytes(value, size, language.isBigEndian());
	}

	private BigInteger toUnsigned(byte[] bytes) {
		return Utils.bytesToBigInteger(bytes, bytes.length, language.isBigEndian(), false);
	}

	private static boolean isMemoryItem(String location) {
		return location.startsWith("[");
	}

	private Address memoryAddress(String location) {
		return toAddr(Long.parseLong(location.substring(1, location.indexOf(':')), HEX));
	}

	private static int memorySize(String location) {
		return Integer.parseInt(location.substring(location.indexOf(':') + 1, location.length() - 1));
	}
}
