// Checks that Ghidra's assembler, which is generated from the language, turns the text of the
// instructions of the current program back into their bytes.
// Script argument: <report file>
//@category M32R
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;

import ghidra.app.plugin.assembler.Assembler;
import ghidra.app.plugin.assembler.Assemblers;
import ghidra.app.plugin.assembler.sleigh.sem.AssemblyPatternBlock;
import ghidra.app.plugin.assembler.sleigh.sem.AssemblyResolution;
import ghidra.app.plugin.assembler.sleigh.sem.AssemblyResolvedPatterns;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;

public class AssemblerRoundTrip extends GhidraScript {

	private static final int SAMPLES_PER_FORM = 3;
	private static final String NUMBER = "0x[0-9a-fA-F]+";

	private enum Outcome {
		SAME_BYTES, OTHER_ENCODING_CHOSEN, DIFFERENT_BYTES, NOT_ASSEMBLED
	}

	private static final class MnemonicResult {
		final Map<Outcome, Integer> counts = new TreeMap<>();
		final Map<Outcome, String> examples = new TreeMap<>();
	}

	private Assembler assembler;
	private String lastError = "";

	@Override
	public void run() throws Exception {
		String[] arguments = getScriptArgs();
		if (arguments.length != 1) {
			throw new IllegalArgumentException("usage: AssemblerRoundTrip.java <report file>");
		}
		assembler = Assemblers.getAssembler(currentProgram);

		Map<String, Integer> samplesPerForm = new HashMap<>();
		Map<String, MnemonicResult> results = new TreeMap<>();
		for (Instruction instruction : currentProgram.getListing().getInstructions(true)) {
			monitor.checkCancelled();
			String form = instruction.toString().replaceAll(NUMBER, "N");
			if (samplesPerForm.merge(form, 1, Integer::sum) > SAMPLES_PER_FORM) {
				continue;
			}
			Outcome outcome = assembleAgain(instruction);
			MnemonicResult result =
				results.computeIfAbsent(instruction.getMnemonicString(), mnemonic -> new MnemonicResult());
			result.counts.merge(outcome, 1, Integer::sum);
			result.examples.putIfAbsent(outcome, describeExample(instruction, outcome));
		}
		writeReport(arguments[0], results);
	}

	/** The encodings the assembler offers for NOP at an address, as sorted hex text. */
	private String nopEncodingsAt(Address address) throws Exception {
		TreeSet<String> encodings = new TreeSet<>();
		for (AssemblyResolution resolution : assembler.resolveLine(address, "NOP")) {
			if (resolution instanceof AssemblyResolvedPatterns patterns) {
				encodings.add(patterns.getInstruction().fillMask().toString().replace(":", ""));
			}
		}
		return String.join(" ", encodings);
	}

	private Outcome assembleAgain(Instruction instruction) throws Exception {
		byte[] original = instruction.getBytes();
		String text = instruction.toString();
		AssemblyPatternBlock context = contextOf(instruction);
		try {
			if (Arrays.equals(original, assembler.assembleLine(instruction.getAddress(), text, context))) {
				return Outcome.SAME_BYTES;
			}
			return isAmongEncodings(instruction, original, context) ? Outcome.OTHER_ENCODING_CHOSEN
					: Outcome.DIFFERENT_BYTES;
		}
		catch (Exception notAssembled) {
			lastError = String.valueOf(notAssembled.getMessage()).lines().findFirst().orElse("");
			return Outcome.NOT_ASSEMBLED;
		}
	}

	private String describeExample(Instruction instruction, Outcome outcome) {
		String example = instruction.getAddress() + "  " + instruction;
		return outcome == Outcome.NOT_ASSEMBLED ? example + "  (" + lastError + ")" : example;
	}

	// The context the program has at the instruction, as when an instruction is patched in the
	// listing. Without it the assembler would use the defaults of the language.
	private AssemblyPatternBlock contextOf(Instruction instruction) {
		return assembler.getContextAt(instruction.getAddress()).fillMask();
	}

	/** True if the assembler offers the original bytes as one of the encodings of the text. */
	private boolean isAmongEncodings(Instruction instruction, byte[] original,
			AssemblyPatternBlock context) throws Exception {
		for (AssemblyResolution resolution : assembler.resolveLine(instruction.getAddress(),
			instruction.toString(), context)) {
			if (resolution instanceof AssemblyResolvedPatterns patterns &&
				Arrays.equals(original, patterns.getInstruction().fillMask().getVals())) {
				return true;
			}
		}
		return false;
	}

	private void writeReport(String reportFile, Map<String, MnemonicResult> results) throws Exception {
		Map<Outcome, Integer> totals = new TreeMap<>();
		try (PrintWriter report = new PrintWriter(reportFile, StandardCharsets.UTF_8)) {
			for (Map.Entry<String, MnemonicResult> entry : results.entrySet()) {
				MnemonicResult result = entry.getValue();
				result.counts.forEach((outcome, count) -> totals.merge(outcome, count, Integer::sum));
				for (Outcome outcome : result.counts.keySet()) {
					if (outcome != Outcome.SAME_BYTES) {
						report.printf("%-22s %-8s %4d  %s%n", outcome, entry.getKey(),
							result.counts.get(outcome), result.examples.get(outcome));
					}
				}
			}
			Address wordStart = currentProgram.getMinAddress();
			report.println("NOP at a word boundary: " + nopEncodingsAt(wordStart));
			report.println("NOP in the second half: " + nopEncodingsAt(wordStart.add(2)));
			report.println("TOTAL " + totals);
		}
	}
}
